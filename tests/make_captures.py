#!/usr/bin/env python3
"""Writes the pcap files that the end-to-end tests read.

Usage: make_captures.py OUTPUT_DIRECTORY

Every address comes from a range reserved for documentation, and the output is
the same on every run.
"""

import ipaddress
import pathlib
import struct
import sys

START = 1767225600  # 2026-01-01 00:00:00 UTC

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

GATEWAY, GATEWAY_MAC = "192.0.2.1", "02:00:00:00:00:01"
CLIENT, CLIENT_MAC = "192.0.2.10", "02:00:00:00:00:10"
ATTACKER, ATTACKER_MAC = "192.0.2.66", "02:00:00:00:00:66"
SERVER = "198.51.100.20"
DNS_SERVER = "198.51.100.53"


# Frames

def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(ethertype, payload, src=CLIENT_MAC, dst=GATEWAY_MAC):
    frame = mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload
    return frame.ljust(60, b"\0")  # the minimum size on a real network


def ip_packet(src, dst, protocol, payload, fragment=0):
    src = ipaddress.ip_address(src)
    dst = ipaddress.ip_address(dst)
    if src.version == 6:
        header = struct.pack("!IHBB", 6 << 28, len(payload), protocol, 64)
        return ethernet(0x86DD, header + src.packed + dst.packed + payload)
    header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 1, fragment,
                         64, protocol, 0) + src.packed + dst.packed
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return ethernet(0x0800, header + payload)


def with_checksum(src, dst, protocol, segment, offset):
    """Fills in the TCP or UDP checksum, which also covers the addresses."""
    pseudo = (ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
              + struct.pack("!II", len(segment), protocol))
    value = checksum(pseudo + segment)
    return segment[:offset] + struct.pack("!H", value) + segment[offset + 2:]


def tcp(src, sport, dst, dport, flags, seq=0, ack=0, data=b""):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags,
                          65535, 0, 0) + data
    return ip_packet(src, dst, 6, with_checksum(src, dst, 6, segment, 16))


def udp(src, sport, dst, dport, data):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return ip_packet(src, dst, 17, with_checksum(src, dst, 17, segment, 6))


def dns(labels, response=False):
    name = b"".join(bytes([len(x)]) + x for x in labels) + b"\0"
    flags = 0x8180 if response else 0x0100
    return struct.pack("!6H", 0x1234, flags, 1, 0, 0, 0) + name + b"\0\1\0\1"


def arp(operation, sender_ip, sender_mac, target_ip, target_mac):
    """Operation 1 is a request, which is broadcast, and 2 is a reply."""
    destination = "ff:ff:ff:ff:ff:ff" if operation == 1 else target_mac
    body = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
            + mac(sender_mac) + ipaddress.ip_address(sender_ip).packed
            + mac(target_mac) + ipaddress.ip_address(target_ip).packed)
    return ethernet(0x0806, body, src=sender_mac, dst=destination)


# Traffic: each function returns a list of (seconds after START, frame)

def connection(at, client, sport, server, dport):
    """A complete TCP connection with one request and one response."""
    c, s = 1000, 9000
    request, response = b"hello", b"world"
    ends = (client, sport, server, dport)
    back = (server, dport, client, sport)
    frames = [
        tcp(*ends, SYN, c),
        tcp(*back, SYN | ACK, s, c + 1),
        tcp(*ends, ACK, c + 1, s + 1),
        tcp(*ends, PSH | ACK, c + 1, s + 1, request),
        tcp(*back, PSH | ACK, s + 1, c + 6, response),
        tcp(*ends, FIN | ACK, c + 6, s + 6),
        tcp(*back, FIN | ACK, s + 6, c + 7),
        tcp(*ends, ACK, c + 7, s + 7),
    ]
    return [(at + i * 0.001, frame) for i, frame in enumerate(frames)]


def benign():
    packets = [
        (0.0, arp(1, CLIENT, CLIENT_MAC, GATEWAY, "00:00:00:00:00:00")),
        (0.1, arp(2, GATEWAY, GATEWAY_MAC, CLIENT, CLIENT_MAC)),
        (0.2, udp(CLIENT, 50000, DNS_SERVER, 53, dns([b"example", b"com"]))),
        (0.3, udp(DNS_SERVER, 53, CLIENT, 50000,
                  dns([b"example", b"com"], response=True))),
    ]
    # More connections in 10 seconds than the flood threshold, all completed.
    for i in range(150):
        packets += connection(1 + i * 0.05, f"192.0.2.{10 + i % 5}", 41000 + i,
                              SERVER, 443)
    # One client using a normal number of services.
    for i, port in enumerate([22, 25, 80, 143, 443, 587, 993, 8080]):
        packets += connection(9 + i * 0.1, CLIENT, 42000 + i, SERVER, port)
    packets += connection(10, "2001:db8::10", 43000, "2001:db8::20", 443)
    packets.append((11, ip_packet(CLIENT, GATEWAY, 1, b"\x08\0\xf7\xff\0\0\0\0")))
    packets.append((20, arp(2, GATEWAY, GATEWAY_MAC, CLIENT, CLIENT_MAC)))
    return packets


def port_scan(ports, interval=0.01, src=ATTACKER, dst=SERVER):
    """A SYN scan. The closed ports answer with RST."""
    packets = []
    for i in range(ports):
        at = i * interval
        packets.append((at, tcp(src, 55555, dst, 1 + i, SYN, 1)))
        packets.append((at + 0.001, tcp(dst, 1 + i, src, 55555, RST | ACK, 0, 2)))
    return packets


def syn_flood(count, interval=0.01):
    """SYNs from many addresses. The server answers but nobody replies."""
    packets = []
    for i in range(count):
        client = f"203.0.113.{1 + i % 250}"
        packets.append((i * interval, tcp(client, 1024 + i, SERVER, 80, SYN, i)))
        packets.append((i * interval + 0.001,
                        tcp(SERVER, 80, client, 1024 + i, SYN | ACK, 5000, i + 1)))
    return packets


def arp_spoof():
    return [
        (0, arp(2, GATEWAY, GATEWAY_MAC, CLIENT, CLIENT_MAC)),
        (1, arp(2, GATEWAY, ATTACKER_MAC, CLIENT, CLIENT_MAC)),
        (2, arp(2, GATEWAY, ATTACKER_MAC, CLIENT, CLIENT_MAC)),
    ]


def hostile():
    """Broken packets, none of which is an attack the detectors look for."""
    syn = tcp(CLIENT, 40000, SERVER, 80, SYN)
    query = udp(CLIENT, 50000, DNS_SERVER, 53, dns([b"example", b"com"]))
    loop = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1"
    name = [b'\x1b[31m"red"', b"a.b\\c"]
    frames = [
        syn[:10],                                  # truncated
        syn[:40],                                  # truncated
        query[:50],                                # truncated
        syn[:14] + b"\x41" + syn[15:],             # malformed: IP header length
        syn[:16] + b"\0\x05" + syn[18:],           # malformed: IP total length
        syn[:46] + b"\xf0" + syn[47:],             # malformed: TCP data offset
        udp(CLIENT, 50000, DNS_SERVER, 53, loop),  # malformed: DNS pointer
        ethernet(0x88CC, b"lldp"),                 # unsupported
        ip_packet("2001:db8::1", "2001:db8::2", 44, b"\0" * 16),  # unsupported
        udp(CLIENT, 50000, DNS_SERVER, 53, dns(name)),  # valid, but the name needs escaping
    ]
    return [(i, frame) for i, frame in enumerate(frames)]


def fragments():
    """Later fragments whose payload would look like a scan if read as TCP."""
    packets = []
    for i in range(100):
        fake_tcp = struct.pack("!HHIIBBHHH", 1, 1 + i, 0, 0, 5 << 4, SYN, 0, 0, 0)
        packets.append((i * 0.01, ip_packet(ATTACKER, SERVER, 6, fake_tcp, 1 + i)))
    return packets


def many_sources():
    return [(i * 0.001, tcp(f"203.0.113.{i}", 1, SERVER, 80, SYN))
            for i in range(50)]


def full_default_table():
    """One source more than the default table holds. FIN probes, because SYNs
    would also be a flood."""
    return [(i * 0.001, tcp(f"2001:db8::{1 + i:x}", 1, "2001:db8:1::1", 80, FIN))
            for i in range(4097)]


def bad_time():
    """The ARP spoof with 2 million microseconds in the second timestamp."""
    data = bytearray(pcap(arp_spoof()))
    second_record = 24 + 16 + 60
    data[second_record + 4:second_record + 8] = struct.pack("<I", 2_000_000)
    return bytes(data)


def refused():
    """One client that keeps trying a closed port."""
    packets = []
    for i in range(100):
        at = i * 0.05
        packets.append((at, tcp(CLIENT, 42000 + i, SERVER, 81, SYN, 1000)))
        packets.append((at + 0.001,
                        tcp(SERVER, 81, CLIENT, 42000 + i, RST | ACK, 0, 1001)))
    return packets


def many_services():
    """One client finishing connections to many ports, as passive FTP does on
    one server, and then to one port on each of many servers."""
    packets = []
    for i in range(30):
        packets += connection(i * 0.1, CLIENT, 43000 + i, SERVER, 50000 + i)
        packets += connection(20 + i * 0.1, CLIENT, 44000 + i,
                              f"198.51.100.{100 + i}", 8000 + i)
    return packets


def shifted(seconds, packets):
    return [(at + seconds, frame) for at, frame in packets]


# Files

def pcap(packets, link_type=1):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type)]
    for at, frame in sorted(packets, key=lambda item: item[0]):
        micros = round(at * 1_000_000)
        out.append(struct.pack("<IIII", START + micros // 1_000_000,
                               micros % 1_000_000, len(frame), len(frame)))
        out.append(frame)
    return b"".join(out)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: make_captures.py OUTPUT_DIRECTORY")
    directory = pathlib.Path(sys.argv[1])
    directory.mkdir(parents=True, exist_ok=True)

    scan = port_scan(100)
    files = {
        "benign": pcap(benign()),
        "port_scan": pcap(scan),
        "port_scan_19": pcap(port_scan(19)),
        "port_scan_slow": pcap(port_scan(60, interval=1)),
        "port_scan_ipv6": pcap(port_scan(30, src="2001:db8::66",
                                         dst="2001:db8::20")),
        "syn_flood": pcap(syn_flood(300)),
        "syn_flood_99": pcap(syn_flood(99)),
        "arp_spoof": pcap(arp_spoof()),
        "hostile": pcap(hostile()),
        "fragments": pcap(fragments()),
        "many_sources": pcap(many_sources()),
        "port_scan_repeated": pcap(port_scan(20)
                                   + shifted(59.9, port_scan(60))),
        "syn_flood_slow": pcap(syn_flood(200, interval=0.2)),
        "full_default_table": pcap(full_default_table()),
        "bad_time": bad_time(),
        "refused": pcap(refused()),
        "many_services": pcap(many_services()),
        "mixed": pcap(benign() + shifted(30, scan) + shifted(40, syn_flood(300))
                      + shifted(50, arp_spoof())),
        "empty": pcap([]),
        "cut_short": pcap(scan)[:-10],
        "not_ethernet": pcap([], link_type=101),
        "not_a_pcap": b"this is not a capture file\n",
    }
    for name, content in files.items():
        (directory / f"{name}.pcap").write_bytes(content)

    # Single frames for libFuzzer to start from.
    corpus = directory / "corpus"
    corpus.mkdir(exist_ok=True)
    samples = benign()[:5] + port_scan(1) + hostile() + fragments()[:1]
    samples += port_scan(1, src="2001:db8::66", dst="2001:db8::20")
    for i, (_, frame) in enumerate(samples):
        (corpus / f"frame_{i:02}").write_bytes(frame)


if __name__ == "__main__":
    main()
