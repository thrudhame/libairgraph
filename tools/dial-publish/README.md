# Bootstrap-dial publishers

Both publishers check the configured zone apexes in public DNS first. If the
seed's exact `airgraph1 <IPv4>:<port>` TXT record is already visible, they skip
the token file and provider API for that zone.

## dynv6

On a Linux seed host with Python 3.9+ and iproute2, run these from this directory:
```sh
sudo install -m 0755 dynv6_publish.py /usr/local/sbin/dynv6_publish.py
sudo install -m 0644 airgraph-dynv6-publish.service airgraph-dynv6-publish.timer /etc/systemd/system/
sudo install -d -m 0750 /etc/airgraph-dial
sudo install -m 0600 /dev/null /etc/airgraph-dial/dynv6.token  # first install only
sudoedit /etc/airgraph-dial/dynv6.token  # put the dynv6 REST API token here
sudoedit /etc/airgraph-dial/env         # set the two variables below
sudo systemctl daemon-reload
sudo systemctl enable --now airgraph-dynv6-publish.timer
```
Set `AIRGRAPH_DIAL_ZONES=seed-a.example,seed-b.example` (replace with your zones) and `AIRGRAPH_DIAL_PORT=1700` before enabling the timer.
For a one-off run, use `sudo systemctl start airgraph-dynv6-publish.service`. Set `AIRGRAPH_DIAL_IP` if the public IPv4 is behind NAT.

## Dynu

On a Linux seed host with Python 3.9+ and iproute2, run these from this directory.
Install both scripts together because the Dynu publisher reuses the DNS and CLI
helpers in `dynv6_publish.py`.

```sh
sudo install -m 0755 dynv6_publish.py dynu_publish.py /usr/local/sbin/
sudo install -m 0644 airgraph-dynu-publish.service airgraph-dynu-publish.timer /etc/systemd/system/
sudo install -d -m 0750 /etc/airgraph-dial
sudo install -m 0600 /dev/null /etc/airgraph-dial/dynu.token  # first install only
sudoedit /etc/airgraph-dial/dynu.token  # put the Dynu REST API v2 API key here
sudoedit /etc/airgraph-dial/dynu.env    # set AIRGRAPH_DIAL_ZONES and AIRGRAPH_DIAL_PORT as above
sudo systemctl daemon-reload
sudo systemctl enable --now airgraph-dynu-publish.timer
```

For a one-off run, use `sudo systemctl start airgraph-dynu-publish.service`. Set
`AIRGRAPH_DIAL_IP` if the public IPv4 is behind NAT, or
`AIRGRAPH_DIAL_TOKEN_FILE` to use a different key file. When running the script
directly, use `--zone` (repeatable), `--port`, `--ip`, and `--token-file` to
override the environment. Use `--dns` to select comma-separated DNS resolvers.

On a DNS miss, the Dynu publisher creates, updates, or deduplicates only apex
TXT records for its own IPv4, leaving other seeds' records intact.
