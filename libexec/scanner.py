"""Local IPv4 inventory and presence monitoring for RaspAP."""

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

STATE = Path("/var/lib/raspap-network-scanner")
IP = "/usr/sbin/ip"
IW = "/usr/sbin/iw"
ARP_SCAN = "/usr/sbin/arp-scan"
ARP_HELPER = "/usr/local/libexec/raspap-network-scanner-arp"
LAN_RANGES = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
MAC = re.compile(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}")
PORTS = {
    22: "SSH", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 554: "RTSP", 631: "IPP", 1883: "MQTT", 8000: "HTTP alternate",
    8080: "HTTP alternate", 8096: "Jellyfin / Emby", 8123: "Home Assistant",
    8443: "HTTPS alternate", 9100: "Raw printing", 32400: "Plex",
}
TYPES = (
    "Computer", "Phone / tablet", "TV / streamer", "Printer", "Camera / recorder",
    "Server / NAS", "Router", "IoT", "Unknown",
)
DEFAULTS = {"enabled": False, "scope": None, "interval": 15, "missing_after": 2}
DEFAULT_PREFERENCES = {"report_limit": 30, "ports": sorted(PORTS), "background": False}
MAX_REPORTS = 300
MAX_PORTS = 64


def command(args, seconds=4, input_text=None, optional=False):
    try:
        process = subprocess.run(
            args, input=input_text, stdin=subprocess.DEVNULL if input_text is None else None,
            capture_output=True, text=True, errors="replace", timeout=seconds,
            cwd="/", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        if optional:
            return ""
        raise RuntimeError(f"{Path(args[0]).name} could not run or timed out.") from error
    if process.returncode:
        if optional:
            return ""
        detail = process.stderr.strip()[:400]
        raise RuntimeError(detail or f"{Path(args[0]).name} could not complete.")
    return process.stdout


def ip_json(*args):
    return json.loads(command([IP, "-j", *args]))


def wifi_peer(name):
    link = command([IW, "dev", name, "link"], optional=True)
    bssid = re.search(r"^Connected to (" + MAC.pattern + r")\b", link, re.MULTILINE)
    ssid = re.search(r"^[ \t]*SSID: (.*)$", link, re.MULTILINE)
    if not bssid:
        return None
    return bssid[1].lower(), ssid[1][:64] if ssid else ""


def interface_contexts(passive_wifi=False):
    """Scope candidates use the actual LAN subnet, never input CIDRs."""
    routes = ip_json("-4", "route", "show", "default")
    listed = set()
    for link in ip_json("address", "show", "up"):
        name = link["ifname"]
        flags = set(link.get("flags", ()))
        if not INTERFACE.fullmatch(name) or link.get("link_type") != "ether":
            continue
        if not {"UP", "LOWER_UP"} <= flags or "NOARP" in flags:
            continue
        if "master" in link:
            continue
        info = command([IW, "dev", name, "info"], optional=True)
        mode_match = re.search(r"^\s*type (\S+)$", info, re.MULTILINE)
        managed = mode_match and mode_match[1] == "managed"
        access_point = mode_match and mode_match[1] == "AP"
        if passive_wifi and not managed:
            continue
        anchor = ""
        ssid = ""
        label = "Ethernet / bridge"
        if managed:
            label = "Wi-Fi uplink"
            peer = wifi_peer(name)
            if peer is None:
                continue
            anchor, ssid = peer
        elif access_point:
            label = "Wi-Fi hotspot"
            anchor = link.get("address", "").lower()
        elif mode_match:
            continue

        for address in link.get("addr_info", ()):
            if address.get("family") != "inet":
                continue
            local = ipaddress.IPv4Interface(f'{address["local"]}/{address["prefixlen"]}')
            if not passive_wifi and not any(local.network.subnet_of(network) for network in LAN_RANGES):
                continue
            # Keep probes bounded even when the attached LAN has a broader prefix.
            network = local.network
            if not passive_wifi and network.prefixlen < 24:
                network = ipaddress.IPv4Interface(f"{local.ip}/24").network
            gateway = next((route["gateway"] for route in routes
                            if route.get("dev") == name and route.get("gateway")
                            and ipaddress.IPv4Address(route["gateway"]) in local.network), "")
            identity = anchor
            if not mode_match and gateway:
                entries = ip_json("-4", "neigh", "show", "to", gateway, "dev", name)
                identity = next((entry["lladdr"].lower() for entry in entries
                                 if MAC.fullmatch(entry.get("lladdr", ""))
                                 and not {"FAILED", "INCOMPLETE"}.intersection(entry.get("state", []))), "")
            fingerprint = [
                name, link.get("address", ""), label,
                str(local.network), str(network), gateway, identity,
            ]
            if passive_wifi:
                fingerprint = ["passive-wifi", name, anchor, ssid, str(network)]
            scope_id = hashlib.sha256(json.dumps(fingerprint).encode()).hexdigest()
            if scope_id in listed:
                continue
            listed.add(scope_id)
            yield {
                "id": scope_id,
                "interface": name, "address": str(local.ip), "network": str(network),
                "label": label, "gateway": gateway, "monitorable": bool(MAC.fullmatch(identity)),
                "access_point": bool(access_point), "gateway_mac": identity if not mode_match else "",
                "wifi_uplink": bool(managed), "ssid": ssid, "bssid": anchor if managed else "",
            }


def find_scope(scope_id):
    return next((scope for scope in interface_contexts() if scope["id"] == scope_id), None)


def settings_scope(scope_id):
    scope = find_scope(scope_id)
    if scope is None:
        raise RuntimeError("The selected interface or network changed. Reload and select it again.")
    return scope


def parse_arp(output, scope, leases):
    devices = {}
    network = ipaddress.IPv4Network(scope["network"])
    for line in output.splitlines():
        fields = line.split("\t", 2)
        if len(fields) != 3 or not MAC.fullmatch(fields[1]):
            continue
        address, mac, vendor = fields
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            continue
        if ip not in network or address == scope["address"]:
            continue
        mac = mac.lower()
        vendor = vendor.strip()[:100]
        if vendor.startswith("(Unknown") or vendor == "(Private)":
            vendor = ""
        device = devices.setdefault(mac, {"mac": mac, "ips": [], "vendor": vendor})
        if address not in device["ips"] and len(device["ips"]) < 16:
            device["ips"].append(address)
    for mac, device in devices.items():
        device["ips"].sort(key=ipaddress.IPv4Address)
        name, leased_ip = leases.get(mac, ("", ""))
        device["name"] = name if leased_ip in device["ips"] else ""
        device["type"] = classify(device, scope["gateway"])
    return devices


def classify(device, gateway, ports=()):
    if gateway and gateway in device["ips"]:
        return "Router"
    hint = f'{device["name"]} {device["vendor"]}'.lower()
    if {631, 9100}.intersection(ports) or re.search(r"printer|epson|laserjet|officejet|brother", hint):
        return "Printer"
    if 554 in ports or re.search(r"(?:^|[\s_-])(?:camera|ipcam)|hikvision|reolink", hint):
        return "Camera / recorder"
    if re.search(r"iphone|android|oneplus|pixel|ipad|galaxy", hint):
        return "Phone / tablet"
    if re.search(r"chromecast|roku|smart.?tv|apple.?tv", hint):
        return "TV / streamer"
    if {8096, 8123, 32400}.intersection(ports) or re.search(r"synology|qnap|jellyfin|homeassistant|raspberry pi", hint):
        return "Server / NAS"
    if re.search(r"macbook|imac|thinkpad|desktop|laptop", hint):
        return "Computer"
    if re.search(r"espressif|shelly|tasmota|tuya", hint):
        return "IoT"
    return "Unknown"


def dhcp_leases():
    leases = {}
    try:
        with Path("/var/lib/misc/dnsmasq.leases").open(errors="replace") as source:
            for index, line in enumerate(source):
                if index >= 10000:
                    break
                fields = line.split()
                if len(fields) == 5 and fields[0].isdigit() and MAC.fullmatch(fields[1]):
                    expires, mac, address, name, _ = fields
                    if int(expires) == 0 or int(expires) > time.time():
                        leases[mac.lower()] = ("" if name == "*" else name[:120], address)
    except OSError:
        pass
    return leases


def root_discovery(scope_id):
    """Only the fixed sudo helper can run this operation."""
    scope = settings_scope(scope_id)
    name = scope["interface"]
    arp_command = [ARP_SCAN, "--interface", name, "--arpspa", scope["address"], "--plain", "--ignoredups"]
    if scope["gateway_mac"]:
        gateway_reply = command([*arp_command, scope["gateway"]])
        matches_gateway = any(
            row.startswith(scope["gateway"] + "\t" + scope["gateway_mac"] + "\t")
            for row in gateway_reply.lower().splitlines()
        )
        if not matches_gateway:
            raise RuntimeError("The Ethernet gateway could not be verified. Reload and select the interface again.")
    hosts = [str(address) for address in ipaddress.IPv4Network(scope["network"]).hosts()
             if str(address) != scope["address"]]
    arp = command([*arp_command, *hosts], seconds=12) if hosts else ""
    leases = dhcp_leases() if scope["access_point"] else {}
    devices = parse_arp(arp, scope, leases)
    if scope["access_point"]:
        stations = command([IW, "dev", name, "station", "dump"])
        for mac in re.findall(r"^Station (" + MAC.pattern + r")\b", stations, re.MULTILINE):
            mac = mac.lower()
            if mac not in devices:
                host, _ = leases.get(mac, ("", ""))
                device = {"mac": mac, "ips": [], "vendor": "", "name": host}
                device["type"] = classify(device, scope["gateway"])
                devices[mac] = device
    settings_scope(scope_id)
    return list(devices.values())


def discover(scope):
    return json.loads(command(["/usr/bin/sudo", "-n", ARP_HELPER], seconds=21,
                              input_text=scope["id"] + "\n"))


def probe_port(scope, address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, scope["interface"].encode() + b"\0")
        conn.bind((scope["address"], 0))
        conn.settimeout(0.65)
        try:
            if conn.connect_ex((address, port)) == 0:
                return {"port": port, "service": PORTS.get(port, "")}
            return None
        except TimeoutError:
            return None


def check_route(scope, address):
    route = ip_json("-4", "route", "get", address, "from", scope["address"], "oif", scope["interface"])
    if not route or route[0].get("dev") != scope["interface"] or route[0].get("gateway"):
        raise RuntimeError("The device is no longer directly reachable on this interface.")


def probe_ports(scope, address, ports):
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = pool.map(lambda port: probe_port(scope, address, port), ports)
        return [result for result in results if result is not None]


def check_ports(scope, address, mac, ports):
    check_route(scope, address)
    # Recheck the device's MAC before making TCP connections to a saved address.
    current = {device["mac"]: device for device in discover(scope)}
    if mac not in current or address not in current[mac]["ips"]:
        raise RuntimeError("This device or IP address changed. Run a fresh scan.")
    results = probe_ports(scope, address, ports)
    settings_scope(scope["id"])
    return results


def apply_types(data, scope, devices):
    overrides = data.get("types", {})
    for device in devices:
        key = scope["id"] + "/" + device["mac"]
        if key in overrides:
            device["type"] = overrides[key]


def read_state():
    try:
        with (STATE / "state.json").open() as source:
            data = json.load(source)
    except FileNotFoundError:
        data = {"settings": DEFAULTS.copy(), "manual": None, "monitor": None, "reports": [], "status": None}
    data["preferences"] = {**DEFAULT_PREFERENCES, **data.get("preferences", {})}
    join = data.setdefault("wifi_join", {"enabled": False, "seen": [], "error": None})
    join.pop("approved", None)
    data["reports"] = data["reports"][:data["preferences"]["report_limit"]]
    return data


def parse_ports(raw):
    parts = re.split(r"[\s,]+", raw.strip())
    if not all(re.fullmatch(r"[0-9]{1,5}", part) and 1 <= int(part) <= 65535 for part in parts):
        raise RuntimeError("Enter TCP port numbers from 1 to 65535, separated by commas or spaces.")
    ports = sorted(set(map(int, parts)))
    if len(ports) > MAX_PORTS:
        raise RuntimeError(f"Choose up to {MAX_PORTS} TCP ports.")
    return ports


@contextlib.contextmanager
def locked_state(blocking=False, skip_unchanged=False):
    with (STATE / "state.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError as error:
            raise RuntimeError("A scan is already running. Try again shortly.") from error
        data = read_state()
        previous = json.dumps(data, ensure_ascii=True) if skip_unchanged else None
        yield data
        encoded = json.dumps(data, ensure_ascii=True)
        if encoded == previous:
            return
        with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as target:
            temporary = Path(target.name)
            try:
                target.write(encoded)
                target.flush()
                os.fsync(target.fileno())
                temporary.replace(STATE / "state.json")
            finally:
                temporary.unlink(missing_ok=True)



def background_job(scan):
    if scan is None:
        return None
    job = scan.get("job")
    return job if job and job["state"] in ("queued", "running") else None


def start_background_if_needed():
    if not background_job(read_state()["manual"]):
        return
    try:
        subprocess.Popen(
            [sys.executable, "-I", str(Path(__file__).resolve()), "background"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, cwd="/", env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except OSError:
        # The installed cron entry can pick up the persisted job on the next tick.
        pass


def record_ports(data, scope, device, address, ports):
    device.setdefault("checks", {})[address] = ports
    device.get("check_errors", {}).pop(address, None)
    checked = {row["port"] for result in device["checks"].values() for row in result}
    device["type"] = classify(device, scope["gateway"], checked)
    apply_types(data, scope, [device])


def background_ports():
    with (STATE / "background.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return

        with locked_state(blocking=True) as data:
            scan = data["manual"]
            job = background_job(scan)
            if job is None:
                return
            job["state"] = "running"
            job_id, scope_id = job["id"], scan["scope"]["id"]
            targets = [
                (index, row["mac"], address)
                for index, row in enumerate(scan["devices"])
                for address in row["ips"]
            ]
            ports, done = job["ports"], job["done"]

        identity_checked_at = float("-inf")
        current = {}
        for index, mac, address in targets[done:]:
            live = background_job(read_state()["manual"])
            if not live or live["id"] != job_id:
                return
            try:
                scope = settings_scope(scope_id)
                if time.monotonic() - identity_checked_at >= 30:
                    current = {row["mac"]: row["ips"] for row in discover(scope)}
                    identity_checked_at = time.monotonic()
            except (OSError, RuntimeError, ValueError) as error:
                with locked_state(blocking=True) as data:
                    job = background_job(data["manual"])
                    if job and job["id"] == job_id:
                        job.update(state="failed", message=str(error))
                return

            error_message = None
            try:
                if address not in current.get(mac, ()):
                    raise RuntimeError("Device no longer detected at this address.")
                check_route(scope, address)
                found = probe_ports(scope, address, ports)
                settings_scope(scope_id)
            except (OSError, RuntimeError, ValueError) as error:
                error_message = str(error)

            with locked_state(blocking=True) as data:
                scan = data["manual"]
                job = background_job(scan)
                if job is None or job["id"] != job_id:
                    return
                device = scan["devices"][index]
                if error_message is None:
                    record_ports(data, scope, device, address, found)
                else:
                    device.setdefault("check_errors", {})[address] = error_message
                    job["skipped"] += 1
                job["done"] += 1
                if job["done"] == job["total"]:
                    job["state"] = "complete"


def report_changes(previous, devices, threshold, now):
    """Keep offline identities for return detection and report each change once."""
    known = previous.copy()
    changes = {"new": [], "returned": [], "missing": []}
    seen = {device["mac"]: device for device in devices}
    for mac, device in seen.items():
        prior = known.get(mac)
        if prior is None:
            changes["new"].append(device)
        elif prior["misses"] >= threshold:
            changes["returned"].append(device)
        known[mac] = {"device": device, "last_seen": now, "misses": 0}
    for mac, entry in previous.items():
        if mac in seen:
            continue
        misses = entry["misses"] + 1
        if misses == threshold:
            changes["missing"].append(entry["device"])
        known[mac] = {**entry, "misses": min(misses, threshold)}
    # Retain up to 30 days of inactive identities and cap churn on busy networks.
    cutoff = now - 30 * 86400
    recent = sorted(known.items(), key=lambda pair: pair[1]["last_seen"], reverse=True)[:2048]
    known = {mac: entry for mac, entry in recent if entry["last_seen"] >= cutoff}
    return known, changes


def monitoring_due(data, now):
    settings, status = data["settings"], data["status"]
    return settings["enabled"] and (not status or now - status["at"] >= settings["interval"] * 60)


def save_report(data, report):
    data["reports"] = [report, *data["reports"]][:data["preferences"]["report_limit"]]


def wifi_neighbors(scope):
    """Read the kernel neighbor table for the connected Wi-Fi interface."""
    name = scope["interface"]
    entries = ip_json("-4", "neigh", "show", "dev", name, "nud", "reachable")
    if wifi_peer(name) != (scope["bssid"], scope["ssid"]):
        raise RuntimeError("The Wi-Fi connection changed while reading observed devices.")
    network = ipaddress.IPv4Network(scope["network"])
    devices = {}
    for entry in entries:
        address = entry.get("dst", "")
        mac = entry.get("lladdr", "").lower()
        if "REACHABLE" not in entry.get("state", []) or not MAC.fullmatch(mac):
            continue
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            continue
        if ip not in network or address == scope["address"] or ip.is_multicast:
            continue
        device = devices.setdefault(mac, {"mac": mac, "ips": [], "name": "", "vendor": ""})
        device["ips"].append(address)
    for device in devices.values():
        device["ips"] = sorted(set(device["ips"]), key=ipaddress.IPv4Address)
        device["type"] = classify(device, scope["gateway"])
    return list(devices.values())


def scan_joined_wifi(data, now):
    join = data["wifi_join"]
    if not join["enabled"]:
        return
    try:
        scopes = list(interface_contexts(passive_wifi=True))
    except (OSError, RuntimeError, ValueError) as error:
        join["error"] = str(error)
        return
    seen = set(join["seen"]).intersection(scope["id"] for scope in scopes)
    join["error"] = None
    for scope in scopes:
        scope_id = scope["id"]
        if scope_id in seen:
            continue
        try:
            devices = wifi_neighbors(scope)
        except (OSError, RuntimeError, ValueError) as error:
            join["error"] = str(error)
            continue
        seen.add(scope_id)
        save_report(data, {"kind": "wifi_join", "passive": True, "at": now,
                           "interface": scope["interface"], "network": scope["network"],
                           "ssid": scope["ssid"], "bssid": scope["bssid"], "gateway": scope["gateway"],
                           "count": len(devices), "devices": devices})
    join["seen"] = sorted(seen)


def cron_due(data, now):
    return data["wifi_join"]["enabled"] or monitoring_due(data, now)


def monitor(data, now):
    if not monitoring_due(data, now):
        return
    options = data["settings"]
    try:
        scope = find_scope(options["scope"])
        if not scope or not scope["monitorable"]:
            data["status"] = {"at": now, "message": "Paused: the saved interface or network is unavailable."}
            return
        devices = discover(scope)
    except (RuntimeError, ValueError) as error:
        data["status"] = {"at": now, "message": f"Scan failed: {error}"}
        return
    apply_types(data, scope, devices)
    prior = data["monitor"]
    known, changes = report_changes(prior["known"] if prior else {}, devices, options["missing_after"], now)
    data["monitor"] = {"known": known}
    data["status"] = {"at": now, "message": "Scan completed."}
    report = {"at": now, "interface": scope["interface"], "network": scope["network"],
              "count": len(devices), "baseline": prior is None, **changes}
    if prior is None:
        report["new"] = []
    save_report(data, report)


def run(args):
    if args.action == "arp":
        if os.geteuid() != 0:
            raise RuntimeError("The discovery helper must run as root.")
        scope_id = sys.stdin.readline(66).strip()
        if not re.fullmatch(r"[a-f0-9]{64}", scope_id):
            raise RuntimeError("Invalid network selection.")
        return root_discovery(scope_id)
    if args.action == "status":
        return {"scopes": list(interface_contexts()), "device_types": TYPES,
                "max_reports": MAX_REPORTS, "max_ports": MAX_PORTS, **read_state()}
    if args.action == "job":
        scan = read_state()["manual"]
        return {"job": scan.get("job") if scan else None}
    if args.action == "scan-view":
        state = read_state()
        return {"manual": state["manual"], "types": state.get("types", {}), "device_types": TYPES}
    if args.action == "background":
        background_ports()
        return None
    if args.action == "cron" and not cron_due(read_state(), int(time.time())):
        return None

    with locked_state(skip_unchanged=args.action == "cron") as data:
        if args.action == "cron":
            now = int(time.time())
            scan_joined_wifi(data, now)
            monitor(data, now)
            return None
        if args.action == "wifi-join":
            join = data["wifi_join"]
            if args.operation == "enable":
                join["enabled"] = True
                return "Wi-Fi connection scans enabled."
            if args.operation == "disable":
                join.update(enabled=False, seen=[], error=None)
                return "Wi-Fi connection scans disabled."
        if args.action == "clear-reports":
            data["reports"] = []
            return "Reports cleared."
        if args.action == "preferences":
            if not 1 <= args.report_limit <= MAX_REPORTS:
                raise RuntimeError(f"Keep between 1 and {MAX_REPORTS} reports.")
            data["preferences"] = {"report_limit": args.report_limit, "ports": parse_ports(args.ports),
                                   "background": args.background}
            data["reports"] = data["reports"][:args.report_limit]
            return "Settings saved."
        if args.action == "settings":
            if args.enabled:
                scope = settings_scope(args.scope)
                if not scope["monitorable"]:
                    raise RuntimeError("A known Wi-Fi peer, hotspot, or gateway MAC is required for monitoring.")
                if not 1 <= args.interval <= 1440 or not 1 <= args.missing <= 10:
                    raise RuntimeError("Enter an interval of 1–1440 minutes and a missing threshold of 1–10 scans.")
                settings = {"enabled": True, "scope": scope["id"], "interval": args.interval,
                            "missing_after": args.missing, "interface": scope["interface"],
                            "network": scope["network"]}
                if scope["id"] != data["settings"]["scope"] or args.missing != data["settings"]["missing_after"]:
                    data["monitor"] = None
                data["settings"] = settings
                data["status"] = None
                return "Monitoring enabled. The next cron tick will start a scan."
            data["settings"]["enabled"] = False
            data["status"] = None
            return "Monitoring disabled."
        if args.action == "scan":
            scope = settings_scope(args.scope)
            devices = discover(scope)
            apply_types(data, scope, devices)
            scan = {"at": int(time.time()), "scope": scope, "devices": devices}
            data["manual"] = scan
            total = sum(len(device["ips"]) for device in devices)
            preferences = data["preferences"]
            if preferences["background"] and total:
                scan["job"] = {"id": uuid.uuid4().hex, "state": "queued", "ports": preferences["ports"],
                               "done": 0, "total": total, "skipped": 0}
            return f"Discovery completed. {len(devices)} device(s) found."
        if args.action == "type":
            scan = data["manual"]
            if not scan or scan["scope"]["id"] != args.scope:
                raise RuntimeError("Run a fresh device scan first.")
            device = next((row for row in scan["devices"] if row["mac"] == args.mac), None)
            if device is None:
                raise RuntimeError("Select a device from the latest scan.")
            overrides = data.setdefault("types", {})
            key = args.scope + "/" + args.mac
            if args.type:
                overrides[key] = args.type
                if len(overrides) > 1024:
                    overrides.pop(next(iter(overrides)))
            else:
                overrides.pop(key, None)
            checked = {port["port"] for result in device.get("checks", {}).values() for port in result}
            device["type"] = overrides.get(key) or classify(device, scan["scope"]["gateway"], checked)
            return "Device type saved."
        if args.action == "ports":
            scan = data["manual"]
            if not scan or scan["scope"]["id"] != args.scope:
                raise RuntimeError("Run a fresh device scan first.")
            scope = settings_scope(args.scope)
            device = next((row for row in scan["devices"] if row["mac"] == args.mac and args.address in row["ips"]), None)
            if not device:
                raise RuntimeError("Select an address from the latest scan.")
            if background_job(scan):
                raise RuntimeError("The background TCP check is still running.")
            ports = check_ports(scope, args.address, args.mac, data["preferences"]["ports"])
            record_ports(data, scope, device, args.address, ports)
            return "TCP check completed."
    raise RuntimeError("Unknown action.")


def main():
    parser = argparse.ArgumentParser()
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("arp", "status", "cron", "job", "scan-view", "background", "clear-reports"):
        actions.add_parser(action)
    actions.add_parser("scan").add_argument("scope")
    ports = actions.add_parser("ports")
    for field in ("scope", "mac", "address"):
        ports.add_argument(field)
    device_type = actions.add_parser("type")
    device_type.add_argument("scope")
    device_type.add_argument("mac")
    device_type.add_argument("type", choices=(*TYPES, ""))
    preferences = actions.add_parser("preferences")
    preferences.add_argument("--report-limit", type=int, required=True)
    preferences.add_argument("--ports", required=True)
    preferences.add_argument("--background", action="store_true")
    wifi_join = actions.add_parser("wifi-join")
    wifi_join.add_argument("operation", choices=("enable", "disable"))
    settings = actions.add_parser("settings")
    settings.add_argument("--enabled", action="store_true")
    settings.add_argument("--scope", default="")
    settings.add_argument("--interval", type=int, default=15)
    settings.add_argument("--missing", type=int, default=2)
    args = parser.parse_args()
    try:
        result = run(args)
        if args.action in ("scan", "cron"):
            start_background_if_needed()
        if result is not None:
            print(json.dumps(result, ensure_ascii=True))
    except (OSError, RuntimeError, ValueError) as error:
        if args.action == "cron" and isinstance(error.__cause__, BlockingIOError):
            return 0
        if args.action == "arp":
            print(str(error), file=sys.stderr)
        else:
            print(json.dumps({"error": str(error)}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
