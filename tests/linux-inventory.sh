#!/usr/bin/env bash
# Runs on a disposable Linux CI runner with sudo.
set -euo pipefail

scope_root=$(mktemp -d)
peer_ns=raspap-scanner-peer
local_iface=ns-scan0
worker=/usr/local/share/raspap-network-scanner/current/libexec/scanner.py
run_worker() { sudo -u www-data /usr/bin/python3 -I "$worker" "$@"; }
cleanup() {
    sudo ip netns pids "$peer_ns" 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
    sudo ip netns del "$peer_ns" 2>/dev/null || true
    sudo ip link del "$local_iface" 2>/dev/null || true
    sudo rm -rf -- "$scope_root"
}
trap cleanup EXIT

mkdir -p "$scope_root/web/src/RaspAP/Plugins" "$scope_root/web/includes"
touch "$scope_root/web/src/RaspAP/Plugins/PluginInterface.php" "$scope_root/web/includes/CSRF.php"
sudo bash install.sh --webroot "$scope_root/web"
sudo test -s /etc/cron.d/raspap-network-scanner
sudo systemctl stop cron
sudo ip netns add "$peer_ns"
sudo ip link add "$local_iface" type veth peer name ns-peer0 netns "$peer_ns"
sudo ip addr add 192.168.244.1/29 dev "$local_iface"
sudo ip link set "$local_iface" up
sudo ip netns exec "$peer_ns" ip addr add 192.168.244.2/29 dev ns-peer0
sudo ip netns exec "$peer_ns" ip link set ns-peer0 up
sudo ip route add default via 192.168.244.2 dev "$local_iface" metric 9000
sudo ip netns exec "$peer_ns" python3 -m http.server 8080 --bind 192.168.244.2 > "$scope_root/http.log" 2>&1 &
for attempt in 1 2 3 4 5; do
    if curl --noproxy '*' -fsS --max-time 1 http://192.168.244.2:8080/ >/dev/null; then
        break
    fi
    if [[ $attempt -eq 5 ]]; then cat "$scope_root/http.log" >&2; exit 1; fi
    sleep 1
done

network=$(run_worker status | python3 -c '
import json, sys
scope = next(row for row in json.load(sys.stdin)["scopes"] if row["interface"] == "ns-scan0")
assert scope["network"] == "192.168.244.0/29" and scope["monitorable"], scope
print(scope["id"])
')
run_worker scan "$network"
mac=$(run_worker status | python3 -c '
import json, sys
device = next(row for row in json.load(sys.stdin)["manual"]["devices"] if "192.168.244.2" in row["ips"])
print(device["mac"])
')
run_worker ports "$network" "$mac" 192.168.244.2
run_worker settings --enabled --scope "$network" --interval 1 --missing 2
run_worker cron
run_worker status | python3 -c '
import json, sys
state = json.load(sys.stdin)
assert state["manual"]["devices"][0]["checks"]["192.168.244.2"] == [{"port": 8080, "service": "HTTP alternate"}]
report, = state["reports"]
assert report["baseline"] and report["count"] == 1, report
'
run_worker preferences --report-limit 7 --ports '8080,9999' --background
run_worker scan "$network"
for attempt in {1..20}; do
    job_state=$(run_worker job | python3 -c 'import json, sys; print(json.load(sys.stdin)["job"]["state"])')
    if [[ $job_state == complete ]]; then break; fi
    if [[ $job_state == failed || $attempt -eq 20 ]]; then run_worker job; exit 1; fi
    sleep 1
done
run_worker status | python3 -c '
import json, sys
state = json.load(sys.stdin)
assert state["manual"]["job"]["ports"] == [8080, 9999]
assert state["manual"]["devices"][0]["checks"]["192.168.244.2"] == [{"port": 8080, "service": "HTTP alternate"}]
'
run_worker clear-reports
run_worker status | python3 -c '
import json, sys
state = json.load(sys.stdin)
assert state["reports"] == [] and state["monitor"]["known"] and state["settings"]["enabled"]
'
echo 'Linux installation, inventory, TCP checks, monitoring, and report clearing passed.'
