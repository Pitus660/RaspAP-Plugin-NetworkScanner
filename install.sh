#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
webroot=/var/www/html
libexec=/usr/local/libexec
runtime=/usr/local/share/raspap-network-scanner
state=/var/lib/raspap-network-scanner
sudoers=/etc/sudoers.d/092_raspap_network_scanner
cron=/etc/cron.d/raspap-network-scanner

if [[ $# -eq 2 && $1 == --webroot ]]; then
    webroot=$2
elif [[ $# -ne 0 ]]; then
    echo 'Usage: sudo bash install.sh [--webroot /var/www/html]' >&2
    exit 2
fi
if [[ $EUID -ne 0 ]]; then
    echo 'Run this installer with sudo on the RaspAP host.' >&2
    exit 1
fi
if [[ ! -f $webroot/src/RaspAP/Plugins/PluginInterface.php || ! -f $webroot/includes/CSRF.php ]]; then
    echo "A compatible RaspAP installation was not found in $webroot." >&2
    exit 1
fi
for binary in /usr/sbin/arp-scan /usr/sbin/ip /usr/sbin/iw /usr/bin/python3 /usr/bin/git /usr/bin/curl /usr/sbin/cron /usr/sbin/visudo /usr/bin/flock /usr/bin/timeout; do
    if [[ ! -x $binary ]]; then
        printf 'Missing %s. Install the dependencies listed in README.md.\n' "$binary" >&2
        exit 1
    fi
done
id www-data >/dev/null
plugin_dir=$webroot/plugins/NetworkScanner
if [[ -L $plugin_dir || -L $state || -L $runtime || $source_dir -ef $plugin_dir ]]; then
    echo 'Install from a separate clone using regular directories for the plugin and its state.' >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/sudoers" <<'SUDOERS'
www-data ALL=(root) NOPASSWD: /usr/local/libexec/raspap-network-scanner-arp "", /usr/local/libexec/raspap-network-scanner-update ""
SUDOERS
/usr/sbin/visudo -cf "$work/sudoers"
cat > "$work/cron" <<'CRON'
SHELL=/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
* * * * * www-data /usr/bin/python3 -I /usr/local/share/raspap-network-scanner/current/libexec/scanner.py cron >/dev/null
CRON
install -d -o www-data -g www-data -m 0700 "$state"
install -D -o root -g root -m 0755 "$source_dir/libexec/arp.sh" "$libexec/raspap-network-scanner-arp"
install -D -o root -g root -m 0755 "$source_dir/libexec/update.sh" "$libexec/raspap-network-scanner-update"
"$libexec/raspap-network-scanner-update" --install-local "$source_dir"
install -D -o root -g root -m 0644 "$source_dir/libexec/loader.php" "$plugin_dir/NetworkScanner.php"
ln -sfn -- "$runtime/current/manifest.json" "$plugin_dir/manifest.json"
install -o root -g root -m 0440 "$work/sudoers" "$sudoers"
install -o root -g root -m 0644 "$work/cron" "$cron"
systemctl enable --now cron
echo 'Open Network Scanner from the RaspAP sidebar.'
