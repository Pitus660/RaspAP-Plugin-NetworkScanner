#!/bin/bash
set -euo pipefail

[[ $# -eq 0 && $EUID -eq 0 ]] || exit 2
exec /usr/bin/python3 -I /usr/local/share/raspap-network-scanner/current/libexec/scanner.py arp
