# Control plane

A mesh can have a control plane: three or more nodes that keep the
cluster's desired state, including services and the relationships that
decide who may do what. They keep it in a log replicated with Paxos. Users
and CI talk to it over mutual TLS with certificates from the cluster CA.

## Setting it up

Pick the control nodes when creating the CA. Use at least three; any
majority can make progress.

```sh
nap mesh init ./ca --control 1,2,3
nap mesh issue --ca ./ca --name edge-1 --slot 1 --tag zone=fra --out ./edge-1   # control node
nap mesh issue --ca ./ca --name edge-2 --slot 2 --tag zone=ams --out ./edge-2   # control node
nap mesh issue --ca ./ca --name edge-3 --slot 3 --tag zone=ams --out ./edge-3   # control node
nap mesh issue --ca ./ca --name edge-9 --slot 9 --tag zone=fra --out ./edge-9   # worker
```

`nap mesh init` also makes an X.509 version of the CA (`x509_ca` in
`cluster.json`), signed with the same key. Each node directory gets
`node.crt.pem` and `node.key.pem`; on control nodes the certificate also
carries the name `control.catnap`. A CA made before this existed gets its
X.509 certificate from `nap mesh x509 --ca ./ca`, after which node
certificates need reissuing.

napd on a control slot starts a replica automatically. Each replica listens
for Paxos on TCP `gossip_port + 3` (7949), inside WireGuard only. It serves
the control API on TCP 7443 at its advertised address, which you can change
with `--control-listen`.

## Users

```sh
nap mesh issue-user --ca ./ca --name root --admin --out ./root   # an administrator
nap mesh issue-user --ca ./ca --name bob --out ./bob --days 30

nap login --cert-dir ./bob --control 203.0.113.10 --control 203.0.113.11
nap whoami                       # user:bob
nap control status               # which replica answered, the leader, log positions
```

`nap login` stores the certificate under `~/.catnap/control/`. Requests go
to the first control node that answers, and each side checks the other:

- The client accepts only a server certificate from the cluster CA that
  carries `control.catnap`. A worker node can't pose as the control plane.
- The server accepts only client certificates from the cluster CA, and
  refuses revoked ones: `nap mesh revoke --ca ./ca user:bob`, with the
  revocation list copied to any member as for nodes. Node and user
  certificates share one serial space and one revocation list.

An `--admin` certificate is allowed everything. That's how the first
relationships get written; after that, administrators can be granted with
`cluster:main#admin@user:NAME` instead of special certificates.

## Who may do what: relationships

Access is relationship-based, as in Google's Zanzibar. You write tuples
`object#relation@subject`. The subject is a user or node (`user:bob`), or
everyone holding a relation on another object (`group:ops#member`).

```sh
nap rel add 'group:ops#member@user:bob' 'namespace:prod#deployer@group:ops#member'
nap rel add 'service:prod/db#caller@service:prod/api'
nap rel ls namespace:prod
nap rel check service:prod/api deploy             # allowed / denied, for you
nap rel check namespace:prod deploy user:carol    # for someone else (needs manage)
nap rel rm 'group:ops#member@user:bob'
```

The object types and how their permissions are computed:

| Type | Relations you write | Permissions |
|---|---|---|
| `cluster:main` | `admin` | `manage`: admin |
| `group:NAME` | `owner`, `member` | `member` includes owners; `manage`: owner |
| `namespace:NAME` | `owner`, `deployer`, `viewer` | `deploy`: deployer or owner; `view`: viewer, deployer or owner; `manage`: owner |
| `service:NS/NAME` | `caller` | `deploy`, `view`, `manage`: from its namespace; `call`: callers |
| `share:NAME` | `owner`, `publisher`, `reader` | `publish`, `read`, `manage` |
| `zone:NAME` | `scheduler` | `schedule`, `manage` |
| `node:NAME` | `scheduler` | `schedule`: the node's or its zone's schedulers |

Writing a tuple needs `manage` on its object. A namespace owner can make
someone a deployer; a deployer can't make anyone an owner. Two relations
belong to catnap alone and can't be written by anyone, administrators
included:

- `service#parent`: set when a service is created, so nobody can move a
  service into a namespace they control.
- `node#zone`: from node certificates.

Service-to-service `caller`, shares and node scheduling are stored and
checked by `nap rel check` now. Enforcing them in the firewall, the file
service and the scheduler comes in the next stages.

## Services

```sh
nap svc deploy --name prod/api --image alpine --replicas 3 --placement zone=fra \
    --port http=8080 --health-port 8080 --health-path /healthz --allow db.internal:5432 \
    -- /usr/bin/api --listen :8080
nap svc deploy -f api.json          # the same as a JSON spec
nap svc ls                          # services you may view
nap svc scale prod/api 5
nap svc rm prod/api
```

Deploying needs `deploy` on the namespace.

## Scheduling and self-healing

The Paxos leader runs the scheduler every 2 seconds and after every change.
It places each missing replica on a node and writes the assignments
through Paxos like any other change, so placement is decided once and
every control node agrees on it. Replica `N` of `prod/api` runs as the VM
`prod-api-N`.

```sh
nap svc ps                    # every replica you may see: node, state, health, restarts, address
nap svc ps prod/api
```

**How a node is chosen.** Nodes are first filtered, then scored.

The filters:
- The node must be alive.
- It must match one of the `--placement` selectors, if the service has any.
- It must have enough memory left. CPUs may be promised 4 times over.
- Every required affinity rule must hold, including other services'
  anti-affinity toward this one.

The score, highest first:
- Preferred rules count first.
- `--spread` favors tag values with fewer replicas.
- Fewer replicas of this service on the node is better.
- Less memory in use is better.
- Ties go to the alphabetically first node name, so the choice is
  deterministic.

Nodes report their capacity, from `/proc/meminfo` and their CPU count,
in their gossip record.

**Affinity.** A rule names a service and a topology: `node`, or a node tag
such as `zone`. The default is `node`.

| Flag | Means |
|---|---|
| `--spread zone` | Spread replicas evenly across zones |
| `--affinity prod/db` | Only on nodes running `prod/db` |
| `--affinity prod/db@zone` | Only in zones where `prod/db` runs |
| `--anti-affinity prod/db` | Never on a node running `prod/db`; `--anti-affinity prod/api` on `prod/api` itself means one per node |
| `--anti-affinity prod/batch@zone` | Never in a zone where `prod/batch` runs |
| `--prefer-affinity …`, `--prefer-anti-affinity …` | The same, as preferences that never block placement |

Required anti-affinity holds both ways. If `prod/batch` must stay away
from `prod/db`, then `prod/db` won't land next to an already placed
`prod/batch` either, whichever was placed first. A replica that no node can
take stays unplaced and shows up missing from `nap svc ps`. The scheduler
retries on every pass.

**Node agents.** Every node's napd runs an agent. It long-polls the
control API with the node's certificate, and only ever gets its own
assignments.
- **Starting:** it starts each assigned replica from
  `~/.catnap/rootfs/<image>`. Use `nap image push` to get images onto
  nodes.
- **Restarting:** it restarts replicas by `--restart` policy (`always`,
  `on-failure`, `never`), backing off from 1 to 30 seconds. A replica that
  fails its health check three times in a row (a TCP connect, or an HTTP
  GET expecting 2xx with `--health-path`) is restarted too.
- **Updating:** when a service's spec changes, its replicas restart with
  the new spec. Changes roll out all at once; staged rollouts are a job for
  something like Temporal on top of this API.
- **Cleaning up:** replicas no longer assigned to the node are stopped and
  removed.

If the control plane can't be reached, the agent keeps running what it
was last told to. Replica status (state, health, restarts, address)
travels in the node's gossip record. That's where `nap svc ps` gets it,
and how the scheduler learns about it.

**Node failure.** When SWIM declares a node down, its replicas stay
assigned to it for the grace period (`napd --reschedule-after`, 30 seconds
by default), then move to other nodes under the same rules. A node that
leaves the mesh altogether (for example, revoked) loses its replicas at
once.

## How it stays consistent

- **Paxos.** The replicas run OmniPaxos: Sequence Paxos with ballot
  leader election. A write is decided once a majority has accepted it, so
  three control nodes survive losing one and five survive losing two. With
  no majority, writes wait and then fail; nothing diverges.
- **Durability.** Each replica writes every Paxos state change to
  `~/.catnap/control/paxos.journal` and fsyncs it before acting on it. A
  restarted replica replays its journal, then catches up from its peers.
- **Authorization when applied.** Every log entry carries who made it, and
  each replica checks permissions when it applies the entry, against the
  state at that exact point in the log. All replicas reach the same
  decision, even for a request accepted by a replica with a stale view. A
  rejected entry changes nothing.
- **Retries.** A write made at a follower is forwarded to the leader. If
  that leader dies before deciding it, the follower proposes it again with
  the same id. Replicas apply an id once, so a retried write can't take
  effect twice.
- **Peer authentication.** Paxos messages travel inside WireGuard, so the
  sending node is known. A message whose claimed sender isn't that node is
  dropped.
- **Reads** (`svc ls`, `rel ls`, `rel check`) come from the answering
  replica's applied state. They may lag a just-made write on another
  replica by a moment.

## Limits

- **Membership is fixed.** The control slots are set in `cluster.json`.
  Changing them needs a Paxos reconfiguration, which isn't implemented.
- **The journal only grows.** There are no snapshots or compaction yet.
  That's fine for control-plane volumes, but not forever.
- **Seed nodes on restart.** Restarted nodes rejoin through `--join`, so
  give every node at least one other member to join.
- **No rolling updates.** A changed spec restarts every replica at once.
- **Images aren't pulled.** The scheduler doesn't check that a node has a
  service's image; a replica on a node without it reports `no-image`. Push
  images to the nodes a service may run on.
