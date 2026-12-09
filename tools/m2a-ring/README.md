# M2a test peer

In a private deployment directory, place `morning_peer.py`, a copy of
`../chat-bridge/chat.py` named `m1_chat.py`, the platform's `airgraph` CLI,
`model.json`, and the fixture's `state/` and `seeds.txt`. Run:

```
python3 -u morning_peer.py ark 10.4.10.193:1770 --root <deployment directory>
```

Use a fresh identity, a free UDP port, and the intended test seed. Never use
the live M1 store. Configure `model.json` as
`{"model":"chat-lan/Qwen3-4B-Q4_K_M","transport":"lan-http"}` for the existing
LAN model endpoint, or set `argv` to the already provisioned model client
for that platform. Valid `probe` entries bypass the model. The wrapper's
`logs/node.log` includes local wall-clock milliseconds when it observed each
CLI row, including trace events. App-level timestamps are not synchronized by
the wrapper.
