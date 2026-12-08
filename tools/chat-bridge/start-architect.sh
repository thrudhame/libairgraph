#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
ip=$(/usr/bin/ip -4 route get 10.4.10.147 | /usr/bin/awk '{for (i=1;i<NF;i++) if ($i=="src") {print $(i+1); exit}}')
if [ -z "$ip" ]; then
    echo 'No LAN IPv4 route to the Airgraph seed' >&2
    exit 1
fi
exec /usr/bin/python3 -B -u chat.py --ip "$ip" --port "${1:-1711}" --control
