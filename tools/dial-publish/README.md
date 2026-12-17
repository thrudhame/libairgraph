# dynv6 bootstrap-dial publisher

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
