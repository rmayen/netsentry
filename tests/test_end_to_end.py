#!/usr/bin/env python3
"""Runs the netsentry program on generated captures and checks what it prints.

Usage: test_end_to_end.py NETSENTRY CAPTURE_DIRECTORY NETSENTRY_FAKE_LIVE

The last one is netsentry linked with tests/fake_pcap.c instead of libpcap.
"""

import json
import os
import pathlib
import subprocess
import sys
import unittest

PROGRAM = ""
FAKE_LIVE = ""
CAPTURES = pathlib.Path()


def run(*args, stdout=subprocess.PIPE, program=None):
    return subprocess.run([program or PROGRAM, *args], stdout=stdout,
                          stderr=subprocess.PIPE, text=True, timeout=60)


def run_with_closed_pipe(*args, program=None):
    """The reader is gone, as in: netsentry ... | head -0"""
    reader, writer = os.pipe()
    os.close(reader)
    try:
        return run(*args, stdout=writer, program=program)
    finally:
        os.close(writer)


class EndToEnd(unittest.TestCase):
    def read(self, name, *args, status):
        """Returns (alerts and queries, summary) from a JSON run."""
        result = run("-r", str(CAPTURES / f"{name}.pcap"), "--json", *args)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, status)
        lines = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(lines[-1]["type"], "summary")
        return lines[:-1], lines[-1]

    def assert_quiet(self, name, *args):
        events, summary = self.read(name, *args, status=0)
        self.assertEqual(events, [])
        self.assertEqual(summary["alerts"], 0)
        return summary

    def test_benign_traffic_is_quiet(self):
        summary = self.assert_quiet("benign")
        self.assertEqual(summary["packets"], 1278)
        self.assertEqual(summary["tcp"], 1272)
        self.assertEqual(summary["udp"], 2)
        self.assertEqual(summary["arp"], 3)
        self.assertEqual(summary["dns_queries"], 1)
        for key in ("truncated", "malformed", "unsupported", "evictions"):
            self.assertEqual(summary[key], 0, key)

    def test_port_scan(self):
        events, summary = self.read("port_scan", status=1)
        self.assertEqual(events, [{
            "type": "port_scan", "time": "2026-01-01T00:00:00.190000Z",
            "source": "192.0.2.66", "ports": 20, "window_seconds": 10}])
        self.assertEqual(summary["packets"], 200)

    def test_port_scan_ipv6(self):
        events, _ = self.read("port_scan_ipv6", status=1)
        self.assertEqual([e["source"] for e in events], ["2001:db8::66"])

    def test_port_scan_below_threshold(self):
        self.assert_quiet("port_scan_19")
        events, _ = self.read("port_scan_19", "--scan-ports", "19", status=1)
        self.assertEqual(events[0]["ports"], 19)

    def test_port_scan_window(self):
        self.assert_quiet("port_scan_slow")
        events, _ = self.read("port_scan_slow", "--scan-window", "60", status=1)
        self.assertEqual(len(events), 1)

    def test_cooldown(self):
        events, _ = self.read("port_scan", "--cooldown", "0", status=1)
        self.assertEqual(len(events), 5)
        events, _ = self.read("syn_flood", "--cooldown", "0", status=1)
        self.assertEqual(len(events), 3)

    def test_default_cooldown(self):
        """The alert at 0.19 s silences this source until 60.19 s."""
        events, _ = self.read("port_scan_repeated", status=1)
        self.assertEqual([e["time"] for e in events],
                         ["2026-01-01T00:00:00.190000Z",
                          "2026-01-01T00:01:00.380000Z"])

    def test_syn_flood(self):
        events, _ = self.read("syn_flood", status=1)
        self.assertEqual(events, [{
            "type": "syn_flood", "time": "2026-01-01T00:00:00.990000Z",
            "target": "198.51.100.20", "port": 80,
            "unfinished_handshakes": 100, "window_seconds": 10}])

    def test_syn_flood_below_threshold(self):
        self.assert_quiet("syn_flood_99")
        events, _ = self.read("syn_flood_99", "--flood-syns", "99", status=1)
        self.assertEqual(len(events), 1)

    def test_syn_flood_window(self):
        self.assert_quiet("syn_flood_slow")
        events, _ = self.read("syn_flood_slow", "--flood-window", "60", status=1)
        self.assertEqual(len(events), 1)

    def test_impossible_timestamp(self):
        events, _ = self.read("bad_time", status=1)
        self.assertEqual(events[0]["time"], "2026-01-01T00:00:01.000000Z")

    def test_completed_connections_are_quiet(self):
        self.assert_quiet("many_services")

    def test_refused_connections_are_quiet(self):
        self.assert_quiet("refused")

    def test_arp_spoof(self):
        events, _ = self.read("arp_spoof", status=1)
        self.assertEqual(events, [{
            "type": "arp_spoof", "time": "2026-01-01T00:00:01.000000Z",
            "ip": "192.0.2.1", "old_mac": "02:00:00:00:00:01",
            "new_mac": "02:00:00:00:00:66"}])

    def test_mixed_traffic(self):
        events, _ = self.read("mixed", status=1)
        self.assertEqual([e["type"] for e in events],
                         ["port_scan", "syn_flood", "arp_spoof"])

    def test_broken_packets_are_counted(self):
        summary = self.assert_quiet("hostile")
        self.assertEqual(summary["packets"], 10)
        self.assertEqual(summary["truncated"], 3)
        self.assertEqual(summary["malformed"], 4)
        self.assertEqual(summary["unsupported"], 2)
        self.assertEqual(summary["dns_queries"], 1)

    def test_hostile_dns_name_is_escaped(self):
        events, _ = self.read("hostile", "--dns", status=0)
        self.assertEqual(events, [{
            "type": "dns_query", "time": "2026-01-01T00:00:09.000000Z",
            "source": "192.0.2.10", "qtype": 1,
            "name": '\\027[31m"red".a\\046b\\092c'}])
        text = run("-r", str(CAPTURES / "hostile.pcap"), "--dns").stdout
        self.assertNotIn("\x1b", text)

    def test_fragments_are_not_read_as_headers(self):
        summary = self.assert_quiet("fragments")
        self.assertEqual(summary["fragments"], 100)
        self.assertEqual(summary["tcp"], 0)

    def test_full_table_is_reported(self):
        summary = self.assert_quiet("many_sources", "--table-size", "10")
        self.assertEqual(summary["evictions"], 40)
        text = run("-r", str(CAPTURES / "many_sources.pcap"),
                   "--table-size", "10").stdout
        self.assertIn("40 entries were evicted", text)
        summary = self.assert_quiet("full_default_table")
        self.assertEqual(summary["evictions"], 1)

    def test_text_output(self):
        result = run("-r", str(CAPTURES / "arp_spoof.pcap"))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.splitlines(), [
            "2026-01-01T00:00:01.000000Z ALERT arp_spoof ip=192.0.2.1 "
            "changed from 02:00:00:00:00:01 to 02:00:00:00:00:66",
            "packets: 3 (tcp 0, udp 0, arp 3, dns queries 0, fragments 0)",
            "not decoded: truncated 0, malformed 0, unsupported 0",
            "alerts: 1"])

    def test_empty_capture(self):
        self.assertEqual(self.assert_quiet("empty")["packets"], 0)

    def test_capture_cut_short(self):
        """What was read before the damage is still reported."""
        result = run("-r", str(CAPTURES / "cut_short.pcap"), "--json")
        self.assertEqual(result.returncode, 3)
        self.assertIn("netsentry:", result.stderr)
        self.assertIn('"port_scan"', result.stdout)

    def test_unreadable_captures(self):
        for name in ("missing", "not_a_pcap", "not_ethernet"):
            with self.subTest(name):
                result = run("-r", str(CAPTURES / f"{name}.pcap"))
                self.assertEqual(result.returncode, 3)
                self.assertEqual(result.stdout, "")
                self.assertIn("netsentry:", result.stderr)

    def test_bad_usage(self):
        capture = str(CAPTURES / "benign.pcap")
        for args in ([], ["-r"], ["--nonsense"], ["-r", capture, "extra"],
                     ["-r", capture, "-i", "en0"],
                     ["-r", capture, "--scan-ports", "1"],
                     ["-r", capture, "--scan-ports", "1001"],
                     ["-r", capture, "--scan-window", "ten"],
                     ["-r", capture, "--flood-syns", ""],
                     ["-r", capture, "--cooldown", "-1"],
                     ["-r", capture, "--table-size", "0"],
                     ["-r", capture, "--table-size", "16385"],
                     ["-r", capture, "--table-size", "99999999999999999999"]):
            with self.subTest(args):
                result = run(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotEqual(result.stderr, "")

    def test_help(self):
        result = run("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)

    def test_closed_pipe(self):
        for args in (["--help"], ["-r", str(CAPTURES / "benign.pcap")],
                     ["-r", str(CAPTURES / "syn_flood.pcap"), "--json"]):
            with self.subTest(args):
                result = run_with_closed_pipe(*args)
                self.assertEqual(result.returncode, 3)
                self.assertIn("could not write", result.stderr)

    def test_live_capture_stops_when_output_fails(self):
        result = run_with_closed_pipe("-i", "endless", "--dns",
                                      program=FAKE_LIVE)
        self.assertEqual(result.stderr,
                         "netsentry: could not write the output\n")
        self.assertEqual(result.returncode, 3)

    def test_live_capture_counts_dropped_packets(self):
        for interface, dropped in (("drops", 7), ("no-stats", None)):
            with self.subTest(interface):
                result = run("-i", interface, "--json", program=FAKE_LIVE)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout)["dropped"], dropped)

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full (Linux)")
    def test_full_disk(self):
        for args in (["--help"], ["-r", str(CAPTURES / "benign.pcap")]):
            with self.subTest(args), open("/dev/full", "w") as full:
                result = run(*args, stdout=full)
                self.assertEqual(result.returncode, 3)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: test_end_to_end.py NETSENTRY CAPTURE_DIRECTORY "
                 "NETSENTRY_FAKE_LIVE")
    PROGRAM = os.path.abspath(sys.argv[1])
    CAPTURES = pathlib.Path(sys.argv[2])
    FAKE_LIVE = os.path.abspath(sys.argv[3])
    unittest.main(argv=sys.argv[:1], verbosity=2)
