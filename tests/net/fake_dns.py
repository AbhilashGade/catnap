"""Tiny authoritative DNS server for tests/net/run.sh: NAME=IP pairs on argv."""
import socket, struct, sys

records = dict(arg.split("=", 1) for arg in sys.argv[2:])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((sys.argv[1], 53))
while True:
    data, peer = sock.recvfrom(512)
    tid, flags, qd = struct.unpack("!HHH", data[:6])
    pos, labels = 12, []
    while data[pos]:
        n = data[pos]; labels.append(data[pos + 1:pos + 1 + n].decode().lower()); pos += n + 1
    qtype = struct.unpack("!H", data[pos + 1:pos + 3])[0]
    question = data[12:pos + 5]
    ip = records.get(".".join(labels))
    answer = b""
    if ip and qtype == 1:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + socket.inet_aton(ip)
    rcode = 0 if ip else 3
    header = struct.pack("!HHHHHH", tid, 0x8180 | rcode, 1, 1 if answer else 0, 0, 0)
    sock.sendto(header + question + answer, peer)
