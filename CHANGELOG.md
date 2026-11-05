# Changelog

All notable changes to the ROInt Node firmware. Versions follow [Semantic Versioning](https://semver.org);
while the network is on testnet, the major version stays 0. The version a node runs is reported as
`firmware` in its `identity` reply (for example `0.4.1-node`).

## 0.4.1 (2026-10-31)

- Fixes a crash right after an upload (reset reason `panic` or `wdt`, so the node restarted about
  every 10 seconds). The HTTP client outlived the network client it used and called `stop()` on
  freed memory when the connection was kept open or closed by the server.
- Update over USB from **Add node → A node I already have** on roint.network. The node ID, key, and
  Wi-Fi are kept.

## 0.4.0 (2026-10-31)

- Guided sample sessions: the server can ask a node to record a timed baseline, exposure, and
  recovery, which the node signs and delivers as one recording.

## 0.3.0 (2026-10-31)

- Offline buffer: signed readings are stored on the board when the server can't be reached and
  sent oldest first once it can.
- Setup hotspot: hold BOOT for 3 s to change Wi-Fi from a phone.
