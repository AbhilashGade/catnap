#!/bin/sh
# End-to-end test of napd --network without KVM. Needs root, iproute2,
# nftables, gcc, curl, python3 and debugfs.
#
#   sudo tests/net/run.sh            # uses target/debug; BIN=... to override
#
# It builds two network namespaces: "cn-host" runs napd, "cn-inet" plays the
# internet (HTTP on 198.51.100.2:80 and :8080 and 198.51.100.3:80, DNS for
# allowed.test and other.test). VMs are fakevm processes on napd's real TAP
# devices, started through a stand-in Firecracker, so the bridge, nftables
# rules, NAT and DNS proxy are the real ones.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug}
WORK=$(mktemp -d /tmp/catnap-nettest.XXXXXX)
CREATED_KVM=""
failures=0

cleanup() {
    set +e
    [ -n "${NAPD_PID:-}" ] && kill "$NAPD_PID" 2>/dev/null && wait "$NAPD_PID" 2>/dev/null
    for ns in cn-inet cn-host; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9
        ip netns del "$ns" 2>/dev/null
    done
    [ -n "$CREATED_KVM" ] && rm -f /dev/kvm
    if [ -n "${KEEP:-}" ]; then
        echo "kept $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

check() { # NAME EXPECTED_SUBSTRING FILE
    if grep -q -- "$2" "$3"; then
        echo "  ok    $1"
    else
        echo "  FAIL  $1 (expected '$2')"
        failures=$((failures + 1))
    fi
}

gcc -O2 -Wall -o "$WORK/fakevm" "$ROOT/tests/net/fakevm.c"
cp "$ROOT/tests/net/fake-firecracker" "$WORK/firecracker"

ip netns add cn-host
ip netns add cn-inet
ip link add cn-up0 type veth peer name cn-up1
ip link set cn-up0 netns cn-host
ip link set cn-up1 netns cn-inet
H="ip netns exec cn-host"
I="ip netns exec cn-inet"
$H ip link set lo up
$H ip addr add 198.51.100.1/24 dev cn-up0
$H ip link set cn-up0 up
$I ip link set lo up
$I ip addr add 198.51.100.2/24 dev cn-up1
$I ip addr add 198.51.100.3/24 dev cn-up1
$I ip link set cn-up1 up
mkdir -p "$WORK/www"
echo hello > "$WORK/www/ok"
for bind in 198.51.100.2:80 198.51.100.2:8080 198.51.100.3:80; do
    (cd "$WORK/www" && $I python3 -m http.server --bind "${bind%:*}" "${bind#*:}" >/dev/null 2>&1 &)
done
# Records every UDP datagram that reaches the "internet" on port 9999.
$I python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.51.100.3", 9999))
while True:
    data, peer = s.recvfrom(100)
    with open(sys.argv[1], "a") as f:
        f.write(f"{peer[0]} {data.decode()}\n")
' "$WORK/udp.log" &
$I python3 "$ROOT/tests/net/fake_dns.py" 198.51.100.2 allowed.test=198.51.100.2 other.test=198.51.100.3 &

# The Firecracker backend checks /dev/kvm opens; nothing here uses it.
if [ ! -e /dev/kvm ]; then touch /dev/kvm; CREATED_KVM=1; fi
mkdir -p "$WORK/rootfs/etc" "$WORK/home"
touch "$WORK/vmlinux"

export CATNAP_HOME="$WORK/home" CATNAP_FIRECRACKER="$WORK/firecracker" \
    CATNAP_FIRECRACKER_KERNEL="$WORK/vmlinux" CATNAP_AGENT=/bin/true RUST_BACKTRACE=0
$H "$BIN/napd" --network --dns-upstream 198.51.100.2:53 >"$WORK/napd.log" 2>&1 &
NAPD_PID=$!
for _ in $(seq 50); do [ -S "$WORK/home/napd.sock" ] && break; sleep 0.1; done
sleep 0.5

nap() { $H "$BIN/nap" "$@"; }

# vm NAME [nap run options] -- SCRIPT: runs to completion, leaves the log in $WORK/NAME.log.
vm() {
    name=$1; shift
    nap run --name "$name" --hypervisor firecracker --rootfs "$WORK/rootfs" "$@" >/dev/null
    for _ in $(seq 150); do
        nap ps | grep "^$name .*running" >/dev/null || break
        sleep 0.1
    done
    nap logs "$name" >"$WORK/$name.log"
    nap ps | grep "^$name " | sed 's/  */ /g' >>"$WORK/$name.log"
}

echo "restricted egress (--allow allowed.test:80)"
vm restricted --allow allowed.test:80 -- /bin/sh -c '
    curl -s -m 3 -o /dev/null -w "allowed:%{http_code}\n" http://allowed.test/ok
    curl -s -m 3 -o /dev/null -w "otherport:%{http_code}\n" http://allowed.test:8080/ok
    getent hosts other.test >/dev/null && echo dns-other:resolved || echo dns-other:refused
    curl -s -m 3 -o /dev/null -w "byip:%{http_code}\n" http://198.51.100.3/ok
    curl -s -m 2 -o /dev/null -w "metadata:%{http_code}\n" http://169.254.169.254/
    getent hosts restricted.catnap | sed "s/^/self:/"
    exit 7'
L="$WORK/restricted.log"
check "allowed name and port reachable" "allowed:200" "$L"
check "other port on the allowed host rejected" "otherport:000" "$L"
check "name not on the list refused by DNS" "dns-other:refused" "$L"
check "address not on the list rejected" "byip:000" "$L"
check "metadata address blocked" "metadata:000" "$L"
check "own name resolves via .catnap" "self:10.88.0." "$L"
check "exit code reaches nap ps" "exited (7)" "$L"

echo "open egress (--net)"
vm open --net -- /bin/sh -c '
    curl -s -m 3 -o /dev/null -w "other:%{http_code}\n" http://other.test/ok
    curl -s -m 3 -o /dev/null -w "port8080:%{http_code}\n" http://198.51.100.2:8080/ok
    curl -s -m 2 -o /dev/null -w "metadata:%{http_code}\n" http://169.254.169.254/
    ip addr add 10.88.0.250/24 dev eth0
    curl -s -m 3 --interface 10.88.0.250 -o /dev/null -w "spoofed:%{http_code}\n" http://198.51.100.3/ok
    true'
L="$WORK/open.log"
check "any name resolves and connects" "other:200" "$L"
check "any port connects" "port8080:200" "$L"
check "metadata address still blocked" "metadata:000" "$L"
check "spoofed source address dropped" "spoofed:000" "$L"
check "clean exit" "exited (0)" "$L"

echo "no egress (--no-egress)"
vm sealed --no-egress -- /bin/sh -c '
    getent hosts allowed.test >/dev/null && echo dns:resolved || echo dns:refused
    curl -s -m 3 -o /dev/null -w "byip:%{http_code}\n" http://198.51.100.2/ok
    getent hosts sealed.catnap | sed "s/^/self:/"'
L="$WORK/sealed.log"
check "outside names refused" "dns:refused" "$L"
check "outside addresses rejected" "byip:000" "$L"
check ".catnap names still answered" "self:10.88.0." "$L"

echo "VM isolation and address reuse"
# The server sends everything for other VMs through the gateway as well, so
# the hairpin check below sees a full round trip if the host would route it.
nap run --name server --hypervisor firecracker --rootfs "$WORK/rootfs" --net -- \
    /bin/sh -c 'ip route add 10.88.0.0/25 via 10.88.0.1; ip route add 10.88.0.128/25 via 10.88.0.1
        cd /tmp && exec python3 -m http.server 8000' >/dev/null
sleep 1
nap ps | sed 's/  */ /g' >"$WORK/ps.log"
check "nap ps shows the address" "server running" "$WORK/ps.log"
SERVER_IP=$(grep "^server " "$WORK/ps.log" | cut -d" " -f6)
$H curl -s -m 3 -o /dev/null -w "host-to-vm:%{http_code}\n" "http://$SERVER_IP:8000/" >"$WORK/host.log"
check "server VM is up (host reaches it)" "host-to-vm:200" "$WORK/host.log"
vm client --no-egress -- /bin/sh -c "
    curl -s -m 3 -o /dev/null -w 'peer:%{http_code}\\n' http://server.catnap:8000/
    ping -c1 -W1 $SERVER_IP >/dev/null 2>&1 && echo ping:ok || echo ping:blocked
    ip route add $SERVER_IP/32 via 10.88.0.1 dev eth0
    curl -s -m 3 -o /dev/null -w 'hairpin:%{http_code}\\n' http://$SERVER_IP:8000/
    ip route del $SERVER_IP/32
    ip addr add $SERVER_IP/32 dev eth0
    python3 -c \"import socket; s=socket.socket(2, 2); s.bind(('$SERVER_IP', 0)); s.sendto(b'spoofed', ('198.51.100.3', 9999))\"
    sleep 1"
L="$WORK/client.log"
check "VM cannot reach another VM over HTTP" "peer:000" "$L"
check "VM cannot ping another VM" "ping:blocked" "$L"
check "VM cannot reach another VM by routing through the gateway" "hairpin:000" "$L"
touch "$WORK/udp.log"
if grep -q spoofed "$WORK/udp.log"; then
    echo "  FAIL  a packet with another VM's address got out"; failures=$((failures + 1))
else
    echo "  ok    borrowing another VM's address gets nothing out"
fi
nap stop --force server >/dev/null 2>&1 || true
sleep 1
$H nft list ruleset >"$WORK/rules.log"
$H ip -o link show >"$WORK/links.log"
if grep -q "v0a5800" "$WORK/rules.log" || grep -q " cn0a5800" "$WORK/links.log"; then
    echo "  FAIL  rules or TAP devices left behind"; failures=$((failures + 1))
else
    echo "  ok    every VM's rules and TAP device removed"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed; napd log:"
    cat "$WORK/napd.log"
    exit 1
fi
echo "all network checks passed"
