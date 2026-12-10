import importlib.util
import json
from argparse import Namespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("scanner", Path(__file__).parents[1] / "libexec/scanner.py")
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

DEVICE = {"mac": "00:11:22:33:44:55", "ips": ["192.168.8.2"], "name": "", "vendor": "", "type": "Unknown"}
SCOPE = {"id": "test", "interface": "wlan1", "network": "192.168.8.0/24", "monitorable": True}


class ScannerTests(unittest.TestCase):
    def test_inventory_ignores_outside_addresses_and_self(self):
        scope = dict(SCOPE, address="192.168.8.4", gateway="192.168.8.1")
        output = ("192.168.8.2\t00:11:22:33:44:55\t(Unknown)\n"
                  "192.168.8.1\t06:11:22:33:44:66\tVendor\n"
                  "192.168.8.4\t00:11:22:33:44:77\tRouter host\n"
                  "192.168.9.9\t00:11:22:33:44:88\tOut of scope")
        leases = {DEVICE["mac"]: ("oneplus", DEVICE["ips"][0])}
        devices = scanner.parse_arp(output, scope, leases)
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[DEVICE["mac"]]["type"], "Phone / tablet")
        self.assertEqual(devices["06:11:22:33:44:66"]["type"], "Router")

    def test_scope_is_bound_to_the_wifi_peer_and_caps_broad_networks(self):
        def net_info(*args):
            if args == ("-4", "route", "show", "default"):
                return [{"dev": "wlan1", "gateway": "192.168.0.1"}]
            self.assertEqual(args, ("address", "show", "up"))
            return [
                {"ifname": "wlan1", "ifindex": 4, "link_type": "ether",
                 "address": "02:22:33:44:55:66", "flags": ["UP", "LOWER_UP"],
                 "addr_info": [{"family": "inet", "local": "192.168.8.2", "prefixlen": 16}]},
                {"ifname": "tailscale0", "link_type": "none", "flags": ["UP", "LOWER_UP"]},
            ]

        with patch.object(scanner, "ip_json", side_effect=net_info), patch.object(
            scanner, "command", side_effect=["\ttype managed\n", "Connected to 00:11:22:33:44:55",
                                             "\ttype managed\n", "Connected to 00:11:22:33:44:66"]
        ):
            first, = scanner.interface_contexts()
            second, = scanner.interface_contexts()
        self.assertEqual(first["network"], SCOPE["network"])
        self.assertTrue(first["monitorable"])
        self.assertNotEqual(first["id"], second["id"])

    def test_missing_devices_are_reported_once_and_recognized_on_return(self):
        known, change = scanner.report_changes({}, [DEVICE], 2, 1)
        self.assertEqual(change["new"], [DEVICE])
        known, change = scanner.report_changes(known, [], 2, 2)
        self.assertEqual(change["missing"], [])
        known, change = scanner.report_changes(known, [], 2, 3)
        self.assertEqual(change["missing"], [DEVICE])
        known, change = scanner.report_changes(known, [], 2, 4)
        self.assertEqual(change["missing"], [])
        moved = dict(DEVICE, ips=["192.168.8.3"])
        _, change = scanner.report_changes(known, [moved], 2, 5)
        self.assertEqual(change["new"], [])
        self.assertEqual(change["returned"], [moved])

    def test_paused_or_failed_scans_do_not_change_baseline_and_interval_is_respected(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "STATE", Path(directory)):
            data = scanner.read_state()
        data["settings"].update(enabled=True, scope=SCOPE["id"], interval=1)
        with patch.object(scanner, "find_scope", return_value=SCOPE), patch.object(
            scanner, "discover", side_effect=[[DEVICE], RuntimeError("unavailable"), []]
        ) as discover:
            scanner.monitor(data, 10)
            scanner.monitor(data, 69)
            scanner.monitor(data, 70)
            self.assertEqual(discover.call_count, 2)
            self.assertEqual(len(data["reports"]), 1)
            self.assertEqual(data["reports"][0]["new"], [])
            self.assertEqual(data["monitor"]["known"][DEVICE["mac"]]["misses"], 0)
            with patch.object(scanner, "find_scope", return_value=None):
                scanner.monitor(data, 130)
            self.assertIn("Paused:", data["status"]["message"])
            self.assertEqual(discover.call_count, 2)
            scanner.monitor(data, 190)
            self.assertEqual(len(data["reports"]), 2)
            self.assertEqual(data["monitor"]["known"][DEVICE["mac"]]["misses"], 1)

    def test_failed_or_concurrent_write_keeps_previous_results(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "STATE", Path(directory)):
            with scanner.locked_state() as data:
                data["manual"] = "previous"
                with self.assertRaisesRegex(RuntimeError, "already running"):
                    with scanner.locked_state():
                        self.fail("Concurrent write unexpectedly acquired lock")
            with self.assertRaisesRegex(ValueError, "failed"):
                with scanner.locked_state() as data:
                    data["manual"] = "incomplete"
                    raise ValueError("failed")
            self.assertEqual(json.loads((Path(directory) / "state.json").read_text())["manual"], "previous")

    def test_existing_reports_use_new_default_and_clear_preserves_monitoring(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "STATE", Path(directory)):
            old = {"settings": dict(scanner.DEFAULTS, enabled=True), "manual": None,
                   "monitor": {"known": {}}, "reports": list(range(60)), "status": None}
            (Path(directory) / "state.json").write_text(json.dumps(old))
            self.assertEqual(scanner.read_state()["reports"], list(range(30)))
            scanner.run(Namespace(action="preferences", report_limit=7, ports="8080, 22 8080", background=True))
            saved = scanner.read_state()
            self.assertEqual(saved["reports"], list(range(7)))
            self.assertEqual(saved["preferences"], {"report_limit": 7, "ports": [22, 8080], "background": True})
            scanner.run(Namespace(action="clear-reports"))
            saved = scanner.read_state()
            self.assertEqual(saved["reports"], [])
            self.assertTrue(saved["settings"]["enabled"])
            self.assertEqual(saved["monitor"], old["monitor"])

    def test_invalid_port_lists(self):
        for raw in ("", "0", "65536", "1-65535", ",".join(map(str, range(1, 66)))):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                scanner.parse_ports(raw)

    def test_background_records_only_live_addresses_and_uses_queued_ports(self):
        scope = dict(SCOPE, gateway="")
        absent = dict(DEVICE, mac="00:11:22:33:44:66", ips=["192.168.8.3"])
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "STATE", Path(directory)):
            scanner.run(Namespace(action="preferences", report_limit=30, ports="8096", background=True))
            with patch.object(scanner, "settings_scope", return_value=scope), patch.object(
                scanner, "discover", side_effect=[[dict(DEVICE), absent], [dict(DEVICE)]]
            ), patch.object(scanner, "check_route"), patch.object(
                scanner, "probe_ports", return_value=[{"port": 8096, "service": "Jellyfin / Emby"}]
            ) as probe:
                scanner.run(Namespace(action="scan", scope=scope["id"]))
                scanner.run(Namespace(action="preferences", report_limit=30, ports="443", background=True))
                scanner.background_ports()
                probe.assert_called_once_with(scope, DEVICE["ips"][0], [8096])
            scan = scanner.read_state()["manual"]
            self.assertEqual((scan["job"]["state"], scan["job"]["done"], scan["job"]["skipped"]), ("complete", 2, 1))
            self.assertEqual(scan["devices"][0]["type"], "Server / NAS")
            self.assertIn(absent["ips"][0], scan["devices"][1]["check_errors"])

    def test_wifi_connection_reports_for_unseen_networks_without_approval(self):
        wifi = dict(SCOPE, ssid="Home", bssid="00:11:22:33:44:55", gateway="192.168.8.1")
        other = dict(wifi, id="other", ssid="Other network", bssid="00:11:22:33:44:66")
        with tempfile.TemporaryDirectory() as directory, patch.object(scanner, "STATE", Path(directory)):
            with scanner.locked_state() as data:
                data["manual"] = {"job": {"id": "in-progress"}}
                data["wifi_join"]["approved"] = {}
            scanner.run(Namespace(action="wifi-join", operation="enable"))
            with patch.object(scanner, "interface_contexts", side_effect=[
                [wifi], [wifi], [other], [other], [wifi],
            ]) as contexts, patch.object(scanner, "wifi_neighbors", return_value=[DEVICE]) as neighbors, patch.object(
                scanner, "discover"
            ) as discover:
                for _ in range(5):
                    scanner.run(Namespace(action="cron"))
            discover.assert_not_called()
            self.assertEqual(neighbors.call_count, 3)
            contexts.assert_called_with(passive_wifi=True)
            result = scanner.read_state()
            self.assertEqual(result["manual"]["job"]["id"], "in-progress")
            self.assertNotIn("approved", result["wifi_join"])
            self.assertEqual([report["ssid"] for report in result["reports"]], ["Home", "Other network", "Home"])
            self.assertTrue(all(report["passive"] for report in result["reports"]))
            self.assertEqual(result["reports"][0]["devices"], [DEVICE])

    def test_passive_wifi_neighbors_ignore_stale_self_and_other_subnet_entries(self):
        scope = dict(SCOPE, address="192.168.8.4", gateway="192.168.8.1",
                     ssid="Home", bssid="00:11:22:33:44:55")
        mac = "00:11:22:33:44:99"
        rows = [
            {"dst": "192.168.8.1", "lladdr": mac, "state": ["REACHABLE"]},
            {"dst": "192.168.8.4", "lladdr": mac, "state": ["REACHABLE"]},
            {"dst": "192.168.8.7", "lladdr": mac, "state": ["STALE"]},
            {"dst": "192.168.1.1", "lladdr": mac, "state": ["REACHABLE"]},
        ]
        with patch.object(scanner, "ip_json", return_value=rows) as ip, patch.object(
            scanner, "wifi_peer", return_value=(scope["bssid"], scope["ssid"])
        ):
            devices = scanner.wifi_neighbors(scope)
            ip.assert_called_once_with("-4", "neigh", "show", "dev", scope["interface"], "nud", "reachable")
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ips"], ["192.168.8.1"])
        self.assertEqual(devices[0]["type"], "Router")

    def test_passive_wifi_scope_works_outside_manual_scan_ranges(self):
        def net_info(*args):
            if args == ("-4", "route", "show", "default"):
                return [{"dev": "wlan1", "gateway": "100.72.0.1"}]
            return [{"ifname": "wlan1", "ifindex": 4, "link_type": "ether",
                     "address": "02:22:33:44:55:66", "flags": ["UP", "LOWER_UP"],
                     "addr_info": [{"family": "inet", "local": "100.72.0.2", "prefixlen": 24}]}]

        with patch.object(scanner, "ip_json", side_effect=net_info), patch.object(
            scanner, "command", side_effect=["\ttype managed\n", "Connected to 00:11:22:33:44:55\n\tSSID: Office",
                                            "\ttype managed\n", "Connected to 00:11:22:33:44:55\n\tSSID: Office"]
        ):
            self.assertEqual(list(scanner.interface_contexts()), [])
            scope, = scanner.interface_contexts(passive_wifi=True)
        self.assertEqual((scope["ssid"], scope["network"], scope["gateway"]), ("Office", "100.72.0.0/24", "100.72.0.1"))

    def test_wired_gateway_change_blocks_full_discovery(self):
        scope = dict(SCOPE, interface="eth0", address="192.168.8.4", gateway="192.168.8.1",
                     gateway_mac="00:11:22:33:44:55", access_point=False)
        with patch.object(scanner, "settings_scope", return_value=scope), patch.object(
            scanner, "command", return_value="192.168.8.1\t00:11:22:33:44:66\tVendor"
        ) as arp:
            with self.assertRaisesRegex(RuntimeError, "gateway could not be verified"):
                scanner.root_discovery(scope["id"])
            arp.assert_called_once()
            self.assertEqual(arp.call_args.args[0][-1], scope["gateway"])


if __name__ == "__main__":
    unittest.main()
