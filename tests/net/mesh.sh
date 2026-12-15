#!/bin/sh
# End-to-end test of napd --mesh without KVM: three network namespaces play
# three hosts on one underlay, each running napd with its own certificate.
# Needs what run.sh needs, plus Nix, `wg` and a WireGuard implementation: the
# kernel module, or a userspace one given as WG_USERSPACE, e.g.
#
#   sudo WG_USERSPACE="boringtun-cli -f --disable-drop-privileges" tests/net/mesh.sh
#
# Checks: membership converges; a VM reaches another node's VM by name when
# they share a group, and not otherwise; shares reach nodes by tag, images
# get installed, tampered content is refused, group shares stay inside the
# group; a VM with no egress installs Nix paths through its node, which
# fetches them from a peer and refuses a corrupted one; a member can't speak
# for another node's subnet inside the overlay; a revocation dropped on one
# node removes the revoked node everywhere.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug}
WORK=$(mktemp -d /tmp/catnap-meshtest.XXXXXX)
CREATED_KVM=""
failures=0
NODES="1 2 3"

cleanup() {
    set +e
    for n in $NODES; do
        pid=$(cat "$WORK/n$n.pid" 2>/dev/null) && kill "$pid" 2>/dev/null
    done
    sleep 0.5
    for ns in cm-n1 cm-n2 cm-n3 cm-wan; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9
        ip netns del "$ns" 2>/dev/null
    done
    rm -f /var/run/wireguard/cnwg1.sock /var/run/wireguard/cnwg2.sock /var/run/wireguard/cnwg3.sock
    [ -n "$CREATED_KVM" ] && rm -f /dev/kvm
    if [ -n "${KEEP:-}" ]; then
        echo "kept $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

ok() { echo "  ok    $1"; }
fail() { echo "  FAIL  $1"; failures=$((failures + 1)); }
check() { # NAME EXPECTED_SUBSTRING FILE
    if grep -q -- "$2" "$3"; then ok "$1"; else fail "$1 (expected '$2')"; fi
}
# Retries a command for up to $1 seconds until it succeeds.
wait_for() {
    t=$1; shift
    for _ in $(seq $((t * 5))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
    return 1
}

gcc -O2 -Wall -o "$WORK/fakevm" "$ROOT/tests/net/fakevm.c"
cp "$ROOT/tests/net/fake-firecracker" "$WORK/firecracker"
if [ ! -e /dev/kvm ]; then touch /dev/kvm; CREATED_KVM=1; fi
mkdir -p "$WORK/rootfs/etc"
touch "$WORK/vmlinux"

# Underlay: a switch in cm-wan, each host on 192.0.2.N/24.
ip netns add cm-wan
ip netns exec cm-wan ip link add sw type bridge
ip netns exec cm-wan ip link set sw up
# Users reach the control API from the switch's own address.
ip netns exec cm-wan ip addr add 192.0.2.254/24 dev sw
for n in $NODES; do
    ip netns add "cm-n$n"
    ip link add "cm-n$n-up" type veth peer name "cm-sw$n"
    ip link set "cm-n$n-up" netns "cm-n$n"
    ip link set "cm-sw$n" netns cm-wan
    ip netns exec cm-wan ip link set "cm-sw$n" master sw up
    ip netns exec "cm-n$n" ip link set lo up
    ip netns exec "cm-n$n" ip addr add "192.0.2.$n/24" dev "cm-n$n-up"
    ip netns exec "cm-n$n" ip link set "cm-n$n-up" up
    echo "nameserver 192.0.2.254" >"$WORK/resolv$n"
done

nap() { # NODE ARGS...
    n=$1; shift
    CATNAP_HOME="$WORK/home$n" ip netns exec "cm-n$n" "$BIN/nap" "$@"
}

echo "certificate authority"
"$BIN/nap" mesh init "$WORK/ca" --control 1,2,3 >/dev/null
"$BIN/nap" mesh issue --ca "$WORK/ca" --name n1 --slot 1 --tag zone=a --group web --out "$WORK/mesh1" >/dev/null
"$BIN/nap" mesh issue --ca "$WORK/ca" --name n2 --slot 2 --tag zone=b --group web --out "$WORK/mesh2" >/dev/null
"$BIN/nap" mesh issue --ca "$WORK/ca" --name n3 --slot 3 --tag zone=b --out "$WORK/mesh3" >/dev/null
if "$BIN/nap" mesh issue --ca "$WORK/ca" --name n4 --slot 2 --out "$WORK/mesh4" >/dev/null 2>&1; then
    fail "CA refused a second certificate for a taken slot"
else
    ok "CA refuses a second certificate for a taken slot"
fi

# Nix stores: n1 serves a small store with one deliberately corrupted path,
# n2 starts empty and has to get everything from n1. Build tiny unsigned paths
# locally so neither this store nor the wrong-key check depends on a binary cache.
cat >"$WORK/good.nix" <<'EOF'
let
  ref = derivation {
    name = "catnap-test-reference";
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" "echo reference > $out" ];
  };
in derivation {
  name = "catnap-test-good";
  system = builtins.currentSystem;
  builder = "/bin/sh";
  args = [ "-c" "echo ${ref} > $out" ];
}
EOF
P_GOOD=$(nix-build --option build-users-group "" --option sandbox false --no-out-link "$WORK/good.nix")
P_REF=$(nix-store -q --references "$P_GOOD")
mkdir "$WORK/bad"
echo "original" >"$WORK/bad/data"
P_BAD=$(nix-store --add "$WORK/bad")
NIX="nix --extra-experimental-features nix-command"
$NIX copy --no-check-sigs --to "local?root=$WORK/nixstore1" "$P_GOOD" "$P_BAD" 2>/dev/null
chmod u+w "$WORK/nixstore1$P_BAD" "$WORK/nixstore1$P_BAD/data"
echo "# tampered" >>"$WORK/nixstore1$P_BAD/data"

export CATNAP_FIRECRACKER="$WORK/firecracker" CATNAP_FIRECRACKER_KERNEL="$WORK/vmlinux" \
    CATNAP_AGENT=/bin/true RUST_BACKTRACE=0 RUST_LOG=info,catnet=debug
start_napd() { # NODE
    n=$1
    # Every node knows another member to rejoin through after a restart.
    join=1
    [ "$n" = 1 ] && join=2
    set -- --mesh "$WORK/mesh$n" --advertise "192.0.2.$n" --dns-upstream 192.0.2.254:53 --join "192.0.2.$join" --reschedule-after 5
    if [ -n "${WG_USERSPACE:-}" ]; then set -- "$@" --wg-userspace "$WG_USERSPACE"; fi
    [ "$n" != 3 ] && set -- "$@" --nix-cache --nix-store "local?root=$WORK/nixstore$n"
    CATNAP_HOME="$WORK/home$n" ip netns exec "cm-n$n" "$BIN/napd" "$@" >>"$WORK/napd$n.log" 2>&1 &
    echo $! >"$WORK/n$n.pid"
}
stop_napd() { # NODE
    pid=$(cat "$WORK/n$1.pid")
    kill "$pid"
    while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
}
for n in $NODES; do start_napd "$n"; done

peers_alive() { [ "$(nap "$1" peers | grep -c " alive ")" -eq "$2" ]; }
echo "membership"
for n in $NODES; do
    if wait_for 30 peers_alive "$n" 2; then ok "n$n sees both other nodes"; else fail "n$n sees both other nodes"; fi
done
nap 3 peers >"$WORK/peers3.log" 2>&1 || true
check "peers carry certificate tags" "zone=a" "$WORK/peers3.log"

# vm NODE NAME [nap run options] -- SCRIPT: runs to completion, log in $WORK/NAME.log.
vm() {
    node=$1 name=$2; shift 2
    nap "$node" run --name "$name" --hypervisor firecracker --rootfs "$WORK/rootfs" "$@" >/dev/null
    for _ in $(seq 150); do
        nap "$node" ps | grep "^$name .*running" >/dev/null || break
        sleep 0.1
    done
    nap "$node" logs "$name" >"$WORK/$name.log"
}

echo "cross-host traffic by group"
nap 2 run --name web2 --hypervisor firecracker --rootfs "$WORK/rootfs" --group web -- \
    /bin/sh -c 'cd /tmp && exec python3 -m http.server 8000' >/dev/null
nap 2 run --name lone2 --hypervisor firecracker --rootfs "$WORK/rootfs" --no-egress -- \
    /bin/sh -c 'cd /tmp && exec python3 -m http.server 8000' >/dev/null
LONE_IP=$(nap 2 ps | sed 's/  */ /g' | grep "^lone2 " | cut -d" " -f6)
# Wait until n1 knows web2 (its record has gossiped over).
seen_web2() { nap 1 peers | grep -q "web2"; }
wait_for 20 seen_web2 || fail "web2's record reached n1"
vm 1 web1 --group web -- /bin/sh -c "
    getent hosts web2.catnap | sed 's/^/name:/'
    # n2 may need a gossip round to learn web1 and open their shared group.
    curl -s -m 3 --retry 10 --retry-delay 1 --retry-all-errors \
        -o /dev/null -w 'group:%{http_code}\\n' http://web2.catnap:8000/
    curl -s -m 3 -o /dev/null -w 'nogroup:%{http_code}\\n' http://$LONE_IP:8000/"
L="$WORK/web1.log"
check "remote VM name resolves" "name:10.88.2." "$L"
check "same group across hosts connects" "group:200" "$L"
check "VM outside the group unreachable across hosts" "nogroup:000" "$L"
vm 1 other1 --net -- /bin/sh -c "curl -s -m 3 -o /dev/null -w 'other:%{http_code}\\n' http://web2.catnap:8000/"
check "VM without the group can't reach it" "other:000" "$WORK/other1.log"
if nap 3 run --name bad3 --hypervisor firecracker --rootfs "$WORK/rootfs" --group web -- /bin/true >"$WORK/bad3.log" 2>&1; then
    fail "a node can't put VMs in groups its certificate doesn't grant"
else
    ok "a node can't put VMs in groups its certificate doesn't grant"
fi

echo "shares by tag"
head -c 300000 /dev/urandom >"$WORK/model.bin"
nap 1 share put "$WORK/model.bin" --to zone=b >/dev/null
held() { nap "$1" share ls | grep "^$2 " | grep -q " yes$"; }
for n in 2 3; do
    if wait_for 30 held "$n" n1/model.bin; then ok "n$n (zone=b) fetched n1's share"; else fail "n$n (zone=b) fetched n1's share"; fi
done
nap 3 share get n1/model.bin "$WORK/model3.bin" >/dev/null 2>&1 || true
if cmp -s "$WORK/model.bin" "$WORK/model3.bin"; then ok "content arrives intact"; else fail "content arrives intact"; fi

mkdir -p "$WORK/home1/rootfs/tiny/etc"
echo "ID=tiny" >"$WORK/home1/rootfs/tiny/etc/os-release"
nap 1 image push tiny --to zone=b >/dev/null
installed() { [ -f "$WORK/home2/rootfs/tiny/etc/os-release" ]; }
if wait_for 30 installed; then ok "an image pushed to zone=b is installed on n2"; else fail "an image pushed to zone=b is installed on n2"; fi

echo "notes" >"$WORK/notes.txt"
nap 2 share put "$WORK/notes.txt" >/dev/null
seen_notes() { nap 1 share ls | grep -q "^n2/notes.txt "; }
wait_for 20 seen_notes || true
nap 1 share ls >"$WORK/ls1.log"
check "a share without --to isn't fetched until asked" "n2/notes.txt .* no$" "$WORK/ls1.log"
nap 1 share get notes.txt "$WORK/notes1.txt" >/dev/null 2>&1 || true
if cmp -s "$WORK/notes.txt" "$WORK/notes1.txt"; then ok "a share is fetched on demand"; else fail "a share is fetched on demand"; fi

echo "original text" >"$WORK/doc.txt"
nap 1 share put "$WORK/doc.txt" --name doc >/dev/null
DOC=$(sha256sum "$WORK/doc.txt" | cut -d" " -f1)
echo "tampered text" >"$WORK/home1/files/blobs/$DOC"
seen_doc() { nap 3 share ls | grep -q "^n1/doc "; }
wait_for 20 seen_doc || true
if nap 3 share get n1/doc "$WORK/doc3.txt" >"$WORK/doc3.log" 2>&1; then
    fail "content that doesn't match the signed digest is refused"
else
    check "content that doesn't match the signed digest is refused" "doesn't match" "$WORK/doc3.log"
fi

echo "files between VMs"
echo "hi-from-n1" >"$WORK/hello.txt"
vm 1 up1 --group web -- /bin/sh -c "
    curl -s -o /dev/null -w 'put:%{http_code}\\n' -T $WORK/hello.txt 'http://host.catnap/shares/hello.txt?group=web'
    curl -s -o /dev/null -w 'othergroup:%{http_code}\\n' -T $WORK/hello.txt 'http://host.catnap/shares/x.txt?group=db'"
check "a VM shares a file with its group" "put:201" "$WORK/up1.log"
check "a VM can't share with a group it isn't in" "othergroup:403" "$WORK/up1.log"
vm 2 rd2 --group web -- /bin/sh -c "
    for i in \$(seq 40); do curl -sf http://host.catnap/shares/hello.txt && break; sleep 0.5; done | sed 's/^/got:/'
    curl -s http://host.catnap/shares | grep -c hello.txt | sed 's/^/listed:/'"
check "a VM in the group on another node reads it" "got:hi-from-n1" "$WORK/rd2.log"
check "it shows in the VM's listing" "listed:1" "$WORK/rd2.log"
vm 2 nog2 --net -- /bin/sh -c "curl -s -o /dev/null -w 'nogroup:%{http_code}\\n' http://host.catnap/shares/hello.txt"
check "a VM outside the group can't read it" "nogroup:404" "$WORK/nog2.log"
if nap 3 share get n1/hello.txt "$WORK/hello3.txt" >"$WORK/hello3.log" 2>&1; then
    fail "a node not granted the group can't fetch it"
else
    ok "a node not granted the group can't fetch it"
fi

HELLO=$(sha256sum "$WORK/hello.txt" | cut -d" " -f1)
ip netns exec cm-n3 curl -s -m 3 -o /dev/null -w 'direct:%{http_code}\n' "http://10.89.0.1:7948/blob/$HELLO" >"$WORK/direct3.log" 2>&1 || true
check "n1 won't serve a group's content to a member without the group" "direct:404" "$WORK/direct3.log"
ip netns exec cm-n3 curl -s -m 3 -o /dev/null -w 'underlay:%{http_code}\n' "http://192.0.2.1:7948/blob/$HELLO" >"$WORK/underlay3.log" 2>&1 || true
check "the peer file service isn't reachable outside the tunnel" "underlay:000" "$WORK/underlay3.log"

echo "Nix through the mesh"
KEY2=$(grep -o 'catnap-n2:[A-Za-z0-9+/=]*' "$WORK/napd2.log" | head -1)
NIXVM="XDG_CACHE_HOME=$WORK/vmcache nix --extra-experimental-features nix-command copy --from http://host.catnap/nix"
vm 2 nixvm --no-egress -- /bin/sh -c "
    $NIXVM --to 'local?root=$WORK/vmstore' --option trusted-public-keys '$KEY2' $P_GOOD >/dev/null 2>&1 && echo good:ok || echo good:fail
    $NIXVM --to 'local?root=$WORK/vmstore' --option trusted-public-keys '$KEY2' $P_BAD >/dev/null 2>&1 && echo bad:ok || echo bad:fail
    $NIXVM --to 'local?root=$WORK/vmstore2' --option trusted-public-keys 'other:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' $P_GOOD >/dev/null 2>&1 && echo wrongkey:ok || echo wrongkey:fail"
L="$WORK/nixvm.log"
check "a VM with no egress installs a path (and its closure) through its node" "good:ok" "$L"
if [ -e "$WORK/vmstore$P_GOOD" ] && [ -e "$WORK/vmstore$P_REF" ]; then
    ok "the path and its reference are in the VM's store"
else
    fail "the path and its reference are in the VM's store"
fi
check "n2 got it from n1's store" "fetched from a peer's Nix store" "$WORK/napd2.log"
check "a NAR that doesn't match its signed hash is refused" "bad:fail" "$L"
check "NAR fetch failure is logged" "NAR doesn't match its hash" "$WORK/napd2.log"
check "clients that don't trust the node's key refuse its paths" "wrongkey:fail" "$L"

echo "control plane"
"$BIN/nap" mesh issue-user --ca "$WORK/ca" --name root --admin --out "$WORK/u-root" >/dev/null
"$BIN/nap" mesh issue-user --ca "$WORK/ca" --name bob --out "$WORK/u-bob" >/dev/null
"$BIN/nap" mesh issue-user --ca "$WORK/ca" --name carol --out "$WORK/u-carol" >/dev/null
u() { # USER ARGS...: nap as a user, from outside the mesh
    who=$1; shift
    CATNAP_HOME="$WORK/client-$who" ip netns exec cm-wan "$BIN/nap" "$@"
}
for who in root bob carol; do
    u "$who" login --cert-dir "$WORK/u-$who" --control 192.0.2.1 --control 192.0.2.2 --control 192.0.2.3 >"$WORK/login-$who.log" 2>&1 || true
done
check "an administrator logs in with a CA-issued certificate" "user:root (administrator)" "$WORK/login-root.log"
check "a plain user logs in" "user:bob" "$WORK/login-bob.log"
has_leader() { u root control status | grep -q "leader slot"; }
if wait_for 20 has_leader; then ok "the control nodes elect a Paxos leader"; else fail "the control nodes elect a Paxos leader"; fi
deploy() { u "$1" svc deploy --hypervisor firecracker --name "$2" --image tiny --replicas "${3:-1}" -- /bin/sleep 1000; }
if deploy bob prod/api >"$WORK/deny.log" 2>&1; then
    fail "a user without a relationship can't deploy"
else
    check "a user without a relationship can't deploy" "may not deploy namespace:prod" "$WORK/deny.log"
fi
u root rel add group:ops#member@user:bob 'namespace:prod#deployer@group:ops#member' >/dev/null
if deploy bob prod/api 2 >"$WORK/deploy.log" 2>&1; then ok "deploying through a group relationship"; else fail "deploying through a group relationship"; cat "$WORK/deploy.log"; fi
if u bob rel add namespace:prod#owner@user:bob >/dev/null 2>&1; then
    fail "a deployer can't make himself owner"
else
    ok "a deployer can't make himself owner"
fi
u bob rel check service:prod/api deploy >"$WORK/check.log" 2>&1 || true
u bob rel check namespace:prod manage >>"$WORK/check.log" 2>&1 || true
check "bob may deploy prod/api" "^allowed" "$WORK/check.log"
check "bob may not manage prod" "^denied" "$WORK/check.log"
u carol svc ls >"$WORK/carol.log" 2>&1 || true
u bob svc ls >"$WORK/bob.log" 2>&1 || true
check "bob sees the service" "prod/api" "$WORK/bob.log"
if grep -q "prod/api" "$WORK/carol.log"; then fail "carol doesn't see a namespace she has no access to"; else ok "carol doesn't see a namespace she has no access to"; fi

LEADER=$(u root control status | sed -n 's/.*leader slot \([0-9]*\).*/\1/p')
stop_napd "$LEADER"
if u bob svc scale prod/api 3 >"$WORK/scale.log" 2>&1; then ok "writes go on with the Paxos leader (n$LEADER) down"; else fail "writes go on with the Paxos leader (n$LEADER) down"; cat "$WORK/scale.log"; fi
start_napd "$LEADER"
CATNAP_HOME="$WORK/client-only$LEADER" ip netns exec cm-wan "$BIN/nap" login --cert-dir "$WORK/u-root" --control "192.0.2.$LEADER" >/dev/null 2>&1 || true
caught_up() { CATNAP_HOME="$WORK/client-only$LEADER" ip netns exec cm-wan "$BIN/nap" svc ls | grep -q "prod/api .* 3 "; }
if wait_for 40 caught_up; then ok "the restarted replica catches up from its journal and peers"; else fail "the restarted replica catches up from its journal and peers"; fi

ip netns exec cm-wan curl -s -m 2 -o /dev/null -w 'paxos:%{http_code}\n' http://192.0.2.1:7949/ >"$WORK/paxosport.log" 2>&1 || true
check "Paxos isn't reachable outside the tunnel" "paxos:000" "$WORK/paxosport.log"

"$BIN/nap" mesh revoke --ca "$WORK/ca" user:bob >/dev/null
for n in $NODES; do cp "$WORK/ca/crl.json" "$WORK/mesh$n/crl.json"; done
refused() { ! u bob whoami >/dev/null 2>&1; }
if wait_for 20 refused; then ok "a revoked user certificate is refused"; else fail "a revoked user certificate is refused"; fi
u root whoami >"$WORK/root-after.log" 2>&1 || true
check "other users are unaffected" "user:root" "$WORK/root-after.log"

echo "overlay source filtering"
# n3 is a valid member. It speaks for its own subnet (10.88.3.0/24) inside
# the overlay, then pretends to be an address in n2's.
B3=$(ip netns exec cm-n3 ip -o -4 addr show | grep "10.88.3.1/" | cut -d" " -f2)
ip netns exec cm-n3 ip addr add 10.88.3.77/32 dev "$B3"
ip netns exec cm-n3 ip addr add 10.88.2.77/32 dev "$B3"
for src in 10.88.3.77 10.88.2.77; do
    ip netns exec cm-n3 curl -s -m 2 --interface "$src" http://10.88.2.1:9/ >/dev/null 2>&1 || true
done
ip netns exec cm-n2 ip neigh show >"$WORK/neigh2.log"
check "a member's own subnet passes the overlay" "10.88.3.77 " "$WORK/neigh2.log"
if grep -q "10.88.2.77 " "$WORK/neigh2.log"; then
    fail "a member's frames claiming another node's subnet are dropped"
else
    ok "a member's frames claiming another node's subnet are dropped"
fi

echo "scheduling"
dep() { u root svc deploy --hypervisor firecracker --image tiny "$@" >>"$WORK/deploys.log" 2>&1; }
dep --name prod/web --replicas 3 --spread zone --health-port 8000 --health-path / -- \
    /bin/sh -c 'cd /tmp && exec python3 -m http.server 8000'
# Three db replicas, zone b only (two nodes), at most one per node: one waits.
dep --name prod/db --replicas 3 --placement zone=b --anti-affinity prod/db -- /bin/sleep 1000
dep --name prod/cache --affinity prod/db -- /bin/sleep 1000
dep --name prod/fra --placement zone=a -- /bin/sleep 1000
dep --name prod/nowhere --placement zone=mars -- /bin/sleep 1000
ps_of() { u root svc ps ${1:+"$1"} 2>/dev/null; }
healthy() { [ "$(ps_of "$1" | grep -c " running .* yes ")" -eq "$2" ]; }
placed() { [ "$(ps_of "$1" | grep -c "^prod-")" -eq "$2" ]; }
if wait_for 60 healthy prod/web 3; then ok "three web replicas run and pass their HTTP health check"; else fail "three web replicas run and pass their HTTP health check"; ps_of prod/web; fi
ps_of prod/web >"$WORK/web-ps.log"
if grep -q " n1 " "$WORK/web-ps.log" && grep -qE " n[23] " "$WORK/web-ps.log"; then
    ok "web is spread across zones a and b"
else
    fail "web is spread across zones a and b"
fi
wait_for 30 placed prod/cache 1 || true
DB_NODES=$(ps_of prod/db | awk '/^prod-/ {print $2}' | sort | tr '\n' ' ')
CACHE_NODE=$(ps_of prod/cache | awk '/^prod-/ {print $2}')
if [ "$DB_NODES" = "n2 n3 " ]; then
    ok "anti-affinity keeps db one per node, leaving the third replica unplaced ($DB_NODES)"
else
    fail "anti-affinity keeps db one per node, leaving the third replica unplaced ($DB_NODES)"
fi
case " $DB_NODES " in *" $CACHE_NODE "*) ok "affinity puts cache next to a db ($CACHE_NODE)" ;; *) fail "affinity puts cache next to a db ($CACHE_NODE vs $DB_NODES)" ;; esac
wait_for 30 placed prod/fra 1 || true
ps_of prod/fra >"$WORK/fra-ps.log"
check "a placement selector pins fra to zone a" " n1 " "$WORK/fra-ps.log"
if placed prod/nowhere 0; then ok "a service no node matches stays unplaced"; else fail "a service no node matches stays unplaced"; fi

# Self-healing: kill a replica's VM and watch the agent bring it back.
WEB_NODE=$(ps_of prod/web | awk '/^prod-web-0 / {print $2}')
N=${WEB_NODE#n}
PID=$(nap "$N" ps | awk '/^prod-web-0 / {print $3}')
kill -9 "$PID" 2>/dev/null || true
restarted() { ps_of prod/web | grep "^prod-web-0 " | grep -q " running .* yes  *[1-9]"; }
if wait_for 40 restarted; then ok "a killed replica is restarted and healthy again"; else fail "a killed replica is restarted and healthy again"; ps_of prod/web; fi

# A node goes away: its replicas move after the grace period.
ps_of >"$WORK/before-down.log"
check "n3 runs replicas before it goes down" " n3 " "$WORK/before-down.log"
stop_napd 3
moved() { ! ps_of | grep -q " n3 " && healthy prod/web 3; }
if wait_for 90 moved; then ok "replicas on a dead node are rescheduled elsewhere"; else fail "replicas on a dead node are rescheduled elsewhere"; ps_of; fi
ps_of prod/db >"$WORK/db-after.log"
if [ "$(awk '/^prod-/ {print $2}' "$WORK/db-after.log" | tr '\n' ' ')" = "n2 " ]; then
    ok "rescheduling doesn't stack db onto the one zone-b node left"
else
    fail "rescheduling doesn't stack db onto the one zone-b node left"
fi
start_napd 3
wait_for 60 peers_alive 3 2 || true

u root svc scale prod/web 1 >/dev/null
scaled_down() { placed prod/web 1 && ! nap 1 ps | grep -q "^prod-web-[12] .*running" && ! nap 2 ps | grep -q "^prod-web-[12] .*running"; }
if wait_for 40 scaled_down; then ok "scaling down stops the extra replicas"; else fail "scaling down stops the extra replicas"; fi
u root svc rm prod/nowhere >/dev/null 2>&1 || true

echo "revocation"
"$BIN/nap" mesh revoke --ca "$WORK/ca" n3 >/dev/null
cp "$WORK/ca/crl.json" "$WORK/mesh1/crl.json"
gone() { ! nap "$1" peers | grep -q "^n3 "; }
if wait_for 30 gone 1 && wait_for 30 gone 2; then
    ok "revoking n3 on one node removes it everywhere"
else
    fail "revoking n3 on one node removes it everywhere"
fi
check "the revocation list reached n2's directory" "serials" "$WORK/mesh2/crl.json"
ip netns exec cm-n2 wg show cnwg2 peers >"$WORK/wg2.log"
N3KEY=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["body"]["wg_key"])' "$WORK/mesh3/node.cert.json")
if grep -q -- "$N3KEY" "$WORK/wg2.log"; then
    fail "n2 removed n3's WireGuard peer"
else
    ok "n2 removed n3's WireGuard peer"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed"
    for n in $NODES; do echo "--- napd n$n"; tail -40 "$WORK/napd$n.log"; done
    exit 1
fi
echo "all mesh checks passed"
