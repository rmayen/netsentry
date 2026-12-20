# netsentry

A small network intrusion detector in C. It reads packets from a pcap file with
libpcap, decodes them, and reports three kinds of suspicious traffic:

- **TCP port scan**: one source probes many different ports in a short time.
- **SYN flood**: one server address and port collects many handshakes that are
  neither finished nor reset.
- **ARP spoofing**: an IP address appears in ARP requests or replies with a
  different MAC address.

It decodes Ethernet, ARP, IPv4, the IPv6 base header, TCP, UDP and DNS queries.

## Build

You need a C17 compiler, CMake 3.21 or later, libpcap and Python 3 (for the
tests). On macOS, libpcap comes with the Xcode command line tools. On Ubuntu:

```
sudo apt-get install build-essential cmake libpcap-dev python3
```

Then:

```
cmake -S . -B build
cmake --build build -j4
```

## Run

Make some sample captures and read one of them:

```
python3 tests/make_captures.py build/captures
./build/netsentry -r build/captures/mixed.pcap
```

This is the output. The capture has normal traffic with one attack of each kind
mixed in.

```
2026-01-01T00:00:30.190000Z ALERT port_scan source=192.0.2.66 probed 20 ports within 10s
2026-01-01T00:00:40.990000Z ALERT syn_flood target=198.51.100.20 port=80 has 100 unfinished handshakes within 10s
2026-01-01T00:00:51.000000Z ALERT arp_spoof ip=192.0.2.1 changed from 02:00:00:00:00:01 to 02:00:00:00:00:66
packets: 2081 (tcp 2072, udp 2, arp 6, dns queries 1, fragments 0)
not decoded: truncated 0, malformed 0, unsupported 0
alerts: 3
```

`--json` prints one object per line:

```
$ ./build/netsentry -r build/captures/mixed.pcap --json
{"type":"port_scan","time":"2026-01-01T00:00:30.190000Z","source":"192.0.2.66","ports":20,"window_seconds":10}
{"type":"syn_flood","time":"2026-01-01T00:00:40.990000Z","target":"198.51.100.20","port":80,"unfinished_handshakes":100,"window_seconds":10}
{"type":"arp_spoof","time":"2026-01-01T00:00:51.000000Z","ip":"192.0.2.1","old_mac":"02:00:00:00:00:01","new_mac":"02:00:00:00:00:66"}
{"type":"summary","packets":2081,"tcp":2072,"udp":2,"arp":6,"dns_queries":1,"fragments":0,"truncated":0,"malformed":0,"unsupported":0,"dropped":null,"alerts":3,"evictions":0}
```

`dropped` is the number of packets libpcap lost in a live capture. It is null for
files, or if the system does not say.

`--dns` also prints each DNS query. `./build/netsentry --help` lists the flags
for thresholds, time windows, the alert cooldown and the table size.

`-i INTERFACE` captures live and usually needs root. It shares all its code with
file reading apart from opening the interface, handling Ctrl-C and counting
dropped packets. The tests run that part with a stand-in for libpcap, not on a
real interface.

| Exit status | Meaning |
| --- | --- |
| 0 | finished, no alerts |
| 1 | finished, at least one alert |
| 2 | bad command line |
| 3 | the capture could not be opened or read to the end, output failed, or there was not enough memory |

## Test

```
ctest --test-dir build --output-on-failure
```

With AddressSanitizer and UBSan:

```
cmake -S . -B build-asan -DNETSENTRY_SANITIZE=ON
cmake --build build-asan -j4
ctest --test-dir build-asan --output-on-failure
```

There are unit tests for the parsers, the table and the detectors, and
end-to-end tests that run the program on generated captures. One of those is
normal traffic that must raise no alerts. `test_mutation` feeds the parser the
same set of damaged packets on every run.

There is also a libFuzzer target. Apple's compiler does not include libFuzzer,
so this needs LLVM Clang, and CI runs it on Linux:

```
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DNETSENTRY_FUZZ=ON
cmake --build build-fuzz -j4
python3 tests/make_captures.py build-fuzz/captures
./build-fuzz/fuzz_packet -max_total_time=60 build-fuzz/captures/corpus
```

## Design decisions

- **Packet bytes are never cast to structs.** Every field is read by offset as
  big-endian, after a bounds check. This avoids alignment, padding and byte order
  problems.
- **Two lengths are checked.** A header must fit in what its parent protocol says
  (otherwise the packet is malformed) and in what was captured (otherwise it is
  truncated). Ethernet padding is therefore never read as data.
- **Time comes from the packets**, so a capture gives the same result whenever it
  is read.
- **A handshake counts as finished only if the client's ACK fits the server's
  sequence number.** A sender using a fake address does not see that number, so
  blind ACKs do not hide a flood. ACKs up to 65535 past it are accepted, in case
  the capture missed the first one. Resets must also carry the right number.
- **Ports whose handshake finishes do not count towards a scan**, so a client
  using many real services is not reported. A connect scan also finishes
  handshakes on open ports, but the closed ones still count. A port keeps counting
  if a second server is tried on it before the first handshake finishes, because
  otherwise a scanner could erase probes by connecting to the same ports of a
  server that helps it.
- **Memory is fixed at startup.** Each detector has one table (4096 entries by
  default), and each entry holds at most as many items as the alert threshold.
  When a table is full, the least recently used entry is dropped. The summary
  then shows a warning with the number of dropped entries. The defaults need
  about 20 MB. The highest thresholds (1000) with the largest table (16384) can
  use about 1.3 GB.
- **Alerts have a cooldown** (60 seconds) so that a long attack does not flood the
  output. It applies to each scanning address, each flooded address and port, and
  each IP address in ARP. A MAC address not yet reported for that IP is still
  reported during the cooldown, up to 3 alerts in total.

## Limitations

- An attacker who uses enough addresses can push entries out of a full table and
  be missed. One host scanning many ports also fills the flood table, which has
  an entry per address and port. The warning tells you it happened, not who did
  it.
- An attacker whose forged packets pass the capture point can hide a port scan or
  a flood by forging the server's SYN-ACK and sending the matching ACK. A forged
  reset also hides a flood, and so does resetting each connection after a real
  SYN-ACK.
- A scan that finds nearly every port open can be missed, since those handshakes
  finish. In turn, a client that opens connections to 20 different ports at the
  same moment is reported, because none of them has finished yet.
- Scans slower than the window, scans spread over many sources, ACK scans, UDP
  scans and sweeps of one port over many hosts are not detected.
- A flood spread over many ports of one host is not detected, because each port
  is counted separately.
- If the capture shows only one direction of the traffic, or misses a SYN-ACK or
  all later ACKs, handshakes never look finished. That can raise false SYN flood
  and port scan alerts.
- A legitimate MAC address change, such as a replaced router or a reused DHCP
  address, looks like ARP spoofing. An attack already running when the capture
  starts is not noticed until the address changes.
- Fragments are not reassembled, and IPv6 extension headers, VLAN tags, DNS over
  TCP and link types other than Ethernet are not decoded. Checksums are not
  verified.
- The table hash has no secret key, so an attacker could choose addresses that
  collide and make lookups slower. The table size limits how slow.
- It has been tested only on generated traffic, not on a real network, so the
  default thresholds are starting points.

## License

MIT. See [LICENSE](LICENSE).
