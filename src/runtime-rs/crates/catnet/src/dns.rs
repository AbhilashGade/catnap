//! DNS proxy on the bridge gateway.
//!
//! Every VM uses it as its resolver. It answers `<vm>.catnap` itself and
//! forwards other names upstream. For a VM with restricted egress it only
//! resolves names on the VM's allow-list (others get REFUSED), and pins the
//! addresses in each answer into the VM's nftables sets before replying, so
//! the VM can connect to exactly what it was allowed to look up.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use catnap_types::net::Egress;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, warn};

use crate::{Shared, nft};

/// Suffix of the names the proxy answers itself.
pub const ZONE: &str = "catnap";
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Serves DNS on `addr` (UDP and TCP) until the process exits.
pub(crate) async fn serve(addr: SocketAddr, shared: Arc<Shared>) -> Result<()> {
    let udp = Arc::new(
        UdpSocket::bind(addr)
            .await
            .with_context(|| format!("binding DNS proxy on udp {addr}"))?,
    );
    let tcp = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding DNS proxy on tcp {addr}"))?;
    {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, peer)) = tcp.accept().await else {
                    continue;
                };
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let mut len = [0_u8; 2];
                    while stream.read_exact(&mut len).await.is_ok() {
                        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(len))];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let reply = answer(&shared, peer, &query).await;
                        let Ok(n) = u16::try_from(reply.len()) else {
                            return;
                        };
                        if stream.write_all(&n.to_be_bytes()).await.is_err()
                            || stream.write_all(&reply).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
    }
    let mut buf = vec![0_u8; 4096];
    loop {
        let (n, peer) = match udp.recv_from(&mut buf).await {
            Ok(got) => got,
            Err(err) => {
                warn!("DNS proxy receive failed: {err}");
                continue;
            }
        };
        let query = buf[..n].to_vec();
        let udp = Arc::clone(&udp);
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let reply = answer(&shared, peer, &query).await;
            let _ = udp.send_to(&reply, peer).await;
        });
    }
}

fn reply_with(query: &Message, code: ResponseCode, answers: Vec<Record>) -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(query.id())
        .set_message_type(MessageType::Response)
        .set_op_code(query.op_code())
        .set_recursion_desired(query.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(code);
    msg.add_queries(query.queries().to_vec());
    msg.add_answers(answers);
    msg.to_vec().unwrap_or_default()
}

/// Handles one query from `peer` and returns the reply bytes.
pub(crate) async fn answer(shared: &Shared, peer: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let Ok(query) = Message::from_vec(raw) else {
        return Vec::new();
    };
    let Some(question) = query.queries().first().cloned() else {
        return reply_with(&query, ResponseCode::FormErr, Vec::new());
    };
    let SocketAddr::V4(peer) = peer else {
        return reply_with(&query, ResponseCode::Refused, Vec::new());
    };
    let vm_ip = *peer.ip();
    let name = question.name().to_ascii().to_ascii_lowercase();
    let name = name.trim_end_matches('.');

    // Names under .catnap: the VMs this node knows about.
    if let Some(vm) = name.strip_suffix(ZONE).and_then(|n| n.strip_suffix('.')) {
        let found = shared.lookup_name(vm);
        return match (found, question.query_type()) {
            (Some(addr), RecordType::A) => reply_with(
                &query,
                ResponseCode::NoError,
                vec![Record::from_rdata(
                    question.name().clone(),
                    5,
                    RData::A(A(addr)),
                )],
            ),
            (Some(_), _) => reply_with(&query, ResponseCode::NoError, Vec::new()),
            (None, _) => reply_with(&query, ResponseCode::NXDomain, Vec::new()),
        };
    }

    let Some(policy) = shared.policy(vm_ip) else {
        return reply_with(&query, ResponseCode::Refused, Vec::new());
    };
    let matching = match policy.egress {
        Egress::Off => return reply_with(&query, ResponseCode::Refused, Vec::new()),
        Egress::Open => Vec::new(),
        Egress::Restricted => {
            let matching: Vec<_> = policy
                .dests
                .iter()
                .filter(|d| d.matches_name(name))
                .cloned()
                .collect();
            if matching.is_empty() {
                debug!(%vm_ip, name, "refused: not on the allow-list");
                return reply_with(&query, ResponseCode::Refused, Vec::new());
            }
            matching
        }
    };

    let reply = match forward(shared.upstream, raw).await {
        Ok(reply) => reply,
        Err(err) => {
            warn!(name, "upstream DNS failed: {err:#}");
            return reply_with(&query, ResponseCode::ServFail, Vec::new());
        }
    };
    if !matching.is_empty()
        && let Ok(msg) = Message::from_vec(&reply)
    {
        let mut addrs = Vec::new();
        let mut ttl = u32::MAX;
        for record in msg.answers() {
            if let RData::A(A(addr)) = record.data() {
                addrs.push(*addr);
                ttl = ttl.min(record.ttl());
            }
        }
        if !addrs.is_empty() {
            let mut batch = String::new();
            for dest in &matching {
                batch.push_str(&nft::pin(
                    vm_ip,
                    dest,
                    &addrs,
                    Duration::from_secs(u64::from(ttl)),
                ));
            }
            // Pin before replying, so the VM's first connection isn't refused.
            if let Err(err) = shared.runner.nft(&batch).await {
                warn!(%vm_ip, name, "pinning DNS answer failed: {err:#}");
                return reply_with(&query, ResponseCode::ServFail, Vec::new());
            }
        }
    }
    reply
}

async fn forward(upstream: SocketAddr, raw: &[u8]) -> Result<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(upstream).await?;
    let mut buf = vec![0_u8; 4096];
    for _ in 0..2 {
        socket.send(raw).await?;
        if let Ok(result) = tokio::time::timeout(UPSTREAM_TIMEOUT, socket.recv(&mut buf)).await {
            let n = result?;
            return Ok(buf[..n].to_vec());
        }
    }
    anyhow::bail!("no answer from {upstream}")
}

/// The first `nameserver` in a resolv.conf.
pub fn upstream_from_resolv_conf(text: &str) -> Option<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().parse::<std::net::IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Runner, VmPolicy};
    use catnap_types::net::Destination;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;
    use std::sync::Mutex;

    fn query(name: &str, kind: RecordType) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(4242).set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_str(name).unwrap(), kind));
        msg.to_vec().unwrap()
    }

    /// A fake upstream that answers every A query with 203.0.113.7, ttl 120.
    async fn fake_upstream() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let q = Message::from_vec(&buf[..n]).unwrap();
                let name = q.queries()[0].name().clone();
                let reply = reply_with(
                    &q,
                    ResponseCode::NoError,
                    vec![Record::from_rdata(
                        name,
                        120,
                        RData::A(A(Ipv4Addr::new(203, 0, 113, 7))),
                    )],
                );
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        addr
    }

    fn shared(upstream: SocketAddr, batches: Arc<Mutex<Vec<String>>>) -> Shared {
        let shared = Shared::new(upstream, Runner::Record(batches));
        shared.insert(
            Ipv4Addr::new(10, 88, 0, 5),
            VmPolicy {
                name: "agent".into(),
                egress: Egress::Restricted,
                dests: vec![Destination::parse("api.example.com:443").unwrap()],
                groups: vec![],
            },
        );
        shared.insert(
            Ipv4Addr::new(10, 88, 0, 6),
            VmPolicy {
                name: "open".into(),
                egress: Egress::Open,
                dests: vec![],
                groups: vec![],
            },
        );
        shared.insert(
            Ipv4Addr::new(10, 88, 0, 7),
            VmPolicy {
                name: "off".into(),
                egress: Egress::Off,
                dests: vec![],
                groups: vec![],
            },
        );
        shared
    }

    fn code(reply: &[u8]) -> (ResponseCode, Vec<Ipv4Addr>) {
        let msg = Message::from_vec(reply).unwrap();
        let addrs = msg
            .answers()
            .iter()
            .filter_map(|r| match r.data() {
                RData::A(A(a)) => Some(*a),
                _ => None,
            })
            .collect();
        (msg.response_code(), addrs)
    }

    #[tokio::test]
    async fn restricted_vm_resolves_and_pins_only_allowed_names() {
        let batches = Arc::new(Mutex::new(Vec::new()));
        let shared = shared(fake_upstream().await, Arc::clone(&batches));
        let vm: SocketAddr = "10.88.0.5:5353".parse().unwrap();

        let ok = answer(&shared, vm, &query("API.example.com.", RecordType::A)).await;
        assert_eq!(
            code(&ok),
            (ResponseCode::NoError, vec![Ipv4Addr::new(203, 0, 113, 7)])
        );
        assert_eq!(
            batches.lock().unwrap().as_slice(),
            ["add element inet catnap d_v0a580005 { 203.0.113.7 . tcp . 443 timeout 120s }\n"]
        );

        let refused = answer(&shared, vm, &query("evil.example.org.", RecordType::A)).await;
        assert_eq!(code(&refused).0, ResponseCode::Refused);
        assert_eq!(batches.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn open_forwards_without_pinning_and_off_refuses() {
        let batches = Arc::new(Mutex::new(Vec::new()));
        let shared = shared(fake_upstream().await, Arc::clone(&batches));
        let open = answer(
            &shared,
            "10.88.0.6:1".parse().unwrap(),
            &query("x.org.", RecordType::A),
        )
        .await;
        assert_eq!(code(&open).0, ResponseCode::NoError);
        assert!(batches.lock().unwrap().is_empty());
        let off = answer(
            &shared,
            "10.88.0.7:1".parse().unwrap(),
            &query("x.org.", RecordType::A),
        )
        .await;
        assert_eq!(code(&off).0, ResponseCode::Refused);
        let stranger = answer(
            &shared,
            "10.88.0.99:1".parse().unwrap(),
            &query("x.org.", RecordType::A),
        )
        .await;
        assert_eq!(code(&stranger).0, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn catnap_zone_names_vms_even_with_egress_off() {
        let batches = Arc::new(Mutex::new(Vec::new()));
        let shared = shared(fake_upstream().await, batches);
        let off: SocketAddr = "10.88.0.7:1".parse().unwrap();
        let found = answer(&shared, off, &query("agent.catnap.", RecordType::A)).await;
        assert_eq!(
            code(&found),
            (ResponseCode::NoError, vec![Ipv4Addr::new(10, 88, 0, 5)])
        );
        let aaaa = answer(&shared, off, &query("agent.catnap.", RecordType::AAAA)).await;
        assert_eq!(code(&aaaa), (ResponseCode::NoError, vec![]));
        let missing = answer(&shared, off, &query("nobody.catnap.", RecordType::A)).await;
        assert_eq!(code(&missing).0, ResponseCode::NXDomain);
    }

    #[test]
    fn reads_the_first_nameserver() {
        assert_eq!(
            upstream_from_resolv_conf(
                "# x\nsearch lan\nnameserver 127.0.0.53\nnameserver 1.1.1.1\n"
            ),
            Some("127.0.0.53:53".parse().unwrap())
        );
        assert_eq!(upstream_from_resolv_conf("search lan\n"), None);
    }
}
