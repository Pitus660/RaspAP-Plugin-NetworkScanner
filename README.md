# Network Scanner for RaspAP

Discover devices on a selected local network from the RaspAP sidebar. Use **Scan** for a one-time inventory or **Monitoring** to keep a local history of devices appearing, going missing, and returning.

| Tab | What you can do |
| --- | --- |
| **Scan** | Select a network adapter, discover IPv4 devices, and see IP addresses, MAC addresses, vendor, DHCP hostname when available, and suggested device type. Edit the type or check common TCP ports on a discovered address. |
| **Monitoring** | Choose an adapter and set the scan interval from 1 to 1,440 minutes. The default interval is 15 minutes. See when each device was last observed. By default, two successful scans without a response mark a device missing. |
| **Reports** | Review or clear the saved monitoring reports. The first establishes a baseline. Later reports show which devices are new, missing, or back. |
| **Settings** | Set report retention, choose the TCP ports to check, and enable background TCP checks. |
| **About** | See the installed and repository versions, open the GitHub project, and install a newer version from the RaspAP UI. |

## Install

Use a native Raspberry Pi OS or Debian installation with RaspAP, systemd, Linux 5.7 or later, and PHP 8.1+ with `proc_open` available. The RaspAP web server must run as `www-data`. Clone outside the web root.

```bash
sudo apt install git curl python3 iproute2 iw arp-scan cron sudo util-linux
git clone https://github.com/Pitus660/RaspAP-Plugin-NetworkScanner.git
cd RaspAP-Plugin-NetworkScanner
sudo bash install.sh
```

If RaspAP uses a different web root, run `sudo bash install.sh --webroot /path/to/raspap`. Reload RaspAP and open **Network Scanner**. RaspAP authentication must be enabled. Scan, settings, and update actions require an administrator session with RaspAP monitor mode disabled.

## Choose a network

**Scan** and **Monitoring** each have their own network selector. It shows the interface name, connection type, discovered subnet, and the router's local IPv4 address. Pick the hotspot interface to see its clients or select the uplink adapter to inventory an upstream private network you manage or have permission to scan. A bridged setup uses the bridge interface that holds the IPv4 address.

Inventory is limited to directly attached private IPv4 LANs. On larger networks the scanner covers the /24 containing the router address. It uses ARP and includes directly associated hotspot clients even when they have no discoverable IPv4 address. DHCP names come from the local dnsmasq leases on the hotspot. A device can be hidden by client isolation or proxying, and a private or rotating MAC can affect the vendor and device identity.

Choose the TCP ports in **Settings**. Click **Check** next to a discovered IPv4 address to test the selected ports. The default list covers common local services. The check is bound to the selected interface and reports ports reachable from the RaspAP host. A service label is based on the TCP port number. The tool does not verify the software or version behind a port. Use **Edit type** to override a suggested type for that MAC address and network.

Turn on **Check selected TCP ports in the background** to apply your list automatically after a manual scan, on each IPv4 address found on the chosen interface. Follow the progress bar and see open ports in **Scan** as each address is processed. The final status stays visible until the next manual scan. You can close the page while they run and return later to review the results. The background check uses the port list saved at the start of the scan. Configure up to 64 distinct port numbers.

## Scan when Wi-Fi connects

Open **Settings → Wi-Fi connection scans** and select **Enable Wi-Fi connection scans**. This single setting applies to every Wi-Fi uplink the router connects to.

Once a minute, the cron job looks for newly connected Wi-Fi uplinks with IPv4 addresses. On a new connection, it records the SSID, BSSID, subnet, gateway when available, and devices already observed by the router. A change of access point or subnet can create a new report. A disconnect and reconnect between cron checks may go unnoticed.

The automatic report reads the local Linux neighbor table and sends no discovery or port probes. Devices that the router has not recently communicated with may be absent from **Reports**. Active discovery and optional TCP checks are available from **Scan** on networks you administer or have permission to scan.

## Schedule monitoring

Select a network in **Monitoring**, set the interval and missing-device threshold, and enable monitoring. A cron entry checks the schedule once a minute. It runs device discovery only when due and only on the saved network. If the interface disappears or the network identity changes, monitoring pauses and resumes once the saved network returns. Wi-Fi uplinks use the access point's BSSID. A roam to a different BSSID can pause monitoring. Ethernet monitoring requires a known gateway MAC.

A missed observation is different from a confirmed disconnect. Devices that sleep, change MACs, or stop replying can appear missing. Failed scans do not increment the missing count. The scheduled job checks device presence. Use **Scan** to check TCP ports.

**Reports** keeps the last 30 monitoring and Wi-Fi connection reports by default. Change the limit under **Settings** (1–300). Use **Clear reports** to delete the saved reports while keeping the monitoring baseline and schedule.

Settings, manual results, and reports are stored on the router in `/var/lib/raspap-network-scanner`. Device information stays on the router. Discovery and reports work offline. The **About** version check and updater need access to GitHub.

## Update or remove

Use **About → Update plugin** when a newer repository version is available. The updater stages the new runtime and switches the active version after the copy completes. Settings and reports are retained. Rerun the host installer from an updated clone if a release changes host dependencies or cron configuration.

To remove the plugin, remove the cron entry and sudoers file first, then the installed plugin and helpers:

```bash
sudo rm /etc/cron.d/raspap-network-scanner /etc/sudoers.d/092_raspap_network_scanner
sudo rm /usr/local/libexec/raspap-network-scanner-{arp,update}
sudo rm -r /var/www/html/plugins/NetworkScanner /usr/local/share/raspap-network-scanner
```

Keep `/var/lib/raspap-network-scanner` to preserve settings and history for a later reinstall.

## Development

The PHP entry point follows the [RaspAP custom plugin documentation](https://docs.raspap.com/features-core/custom-plugins/). A Python worker shares the discovery and report logic between the web UI and cron. Two fixed host helpers handle ARP discovery and updates.

```bash
python3 -B -m unittest discover -s tests -v
php tests/smoke.php
for script in install.sh libexec/arp.sh libexec/update.sh; do bash -n "$script" || exit; done
```

Licensed under [GPL-3.0-only](LICENSE).
