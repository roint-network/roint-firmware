# Changelog

All notable changes to the ROInt Node firmware. Versions follow [Semantic Versioning](https://semver.org);
while the network is on testnet, the major version stays 0. The version a node runs is reported as
`firmware` in its `identity` reply (for example `0.4.1-node`).

## 0.4.2 (2026-12-16)

### Security

- Uploads to roint.network (and its subdomains) verify the server's TLS certificate against the
  pinned Let's Encrypt roots (ISRG Root X1, X2, YE, YR). Before, any certificate was accepted, so a
  hostile Wi-Fi could pose as the server: it could not forge readings (they are signed on the chip),
  but it could drop uploads or send fake sample-session requests. Self-hosted HTTPS servers are
  still accepted without verification; their uploads remain signed.
- The open setup hotspot no longer opens by itself after 5 minutes without Wi-Fi, so jamming the
  Wi-Fi can't let a stranger reconfigure the node. Hold BOOT for 3 s to open it (unchanged), or it
  opens on first boot when no Wi-Fi is set.

### Build

- `platformio.ini` pins `espressif32 @ 8.0.0`: 9.x (Arduino core 4, mbedTLS 4) no longer ships
  `mbedtls/ctr_drbg.h`. CI builds both boards on every pull request.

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
