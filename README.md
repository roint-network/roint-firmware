# ROInt Node firmware

Firmware that turns an ESP32 and one or two MQ gas sensors into a **ROInt Node** on
[ROInt.network](https://roint.network): a sensor device that measures the
environment and signs every reading with its own chip key. A ROInt Node is a data device,
not a blockchain node: it doesn't store or validate the chain. Most people never build it by
hand: the website's **Join** flow flashes it from the browser over USB.

| Board | PlatformIO env | Analog pins |
|---|---|---|
| Classic ESP32 (ESP32-D0WD, DevKit V1) | `esp32-node` | GPIO 32, 33, 34, 35, 36, 39 |
| ESP32-S3 DevKitC-1 | `esp32-s3-node` | GPIO 1–10 |

Supported sensors: MQ-135 and MQ-3 (analog output through a 12 kΩ / 20 kΩ divider).

## What it does

1. **Device identity.** On first boot it generates a P-256 key with the hardware RNG
   and stores it in NVS. The private key never leaves the chip. The node ID is the
   first 8 bytes of SHA-256(public key).
2. **Hardware verification.** It signs one-time challenges from the server over USB,
   proving that this physical board holds the key.
3. **Live test over USB.** It prints raw readings every 2 s for the join flow.
4. **Signed uploads.** Once given Wi-Fi details and a server URL, it POSTs readings to
   `<server>/api/ingest` every 10 s. Each body is signed with the device key
   (`X-ROInt-Signature`, DER over SHA-256 of the exact bytes) and carries a random
   per-boot ID and a sequence number, so the server can reject tampering and replays.
5. **Offline buffer (0.3).** Once online it sets its clock by NTP and adds
   `measured_at` (Unix ms) to every upload. When uploads can't get through, it keeps
   taking a signed reading every 30 s and stores it in LittleFS (two rotating 300 KB
   files, about 12 h; the oldest are dropped when full). When the server is reachable
   again the backlog is sent oldest first, before any new reading, so order and
   signatures are preserved. The server accepts buffered uploads up to 24 h old.
6. **Setup hotspot (0.3).** Hold **BOOT** for 3 s (or boot with no Wi-Fi configured) and
   the node opens an open Wi-Fi network
   `ROInt-<first 6 of node ID>` with a captive page: pick a network, enter the password,
   save. Only Wi-Fi (and, if never set, the server URL) can be changed there; the key and
   identity can't. The hotspot closes after 10 minutes.
   Since 0.4.2 it no longer opens by itself when Wi-Fi drops: someone jamming the Wi-Fi
   could otherwise join it and point the node at their own network.

7. **Sample sessions (0.4).** The reply to a regular upload may carry
   `{"session":{"id","code","baseline_s","exposure_s","recovery_s","interval_ms"}}`. The node
   then pauses environment uploads, POSTs a signed acknowledgement to
   `/api/sessions/<id>/start`, records every channel once per `interval_ms` into RAM (up to
   300 points per channel), and POSTs the whole recording (`raw` and `mv` arrays per channel,
   uptimes, boot ID, session code), signed with the device key, to `/api/sessions/<id>/data`,
   retrying through short network drops. USB statuses: `session_started`,
   `session_recorded`, `session_delivered`, `session_error`.

The classic ESP32 build uses the `huge_app.csv` partition table (3 MB app, 896 KB
LittleFS). NVS stays at `0x9000`, so updating from 0.2 keeps the device key and node ID.

## USB protocol (JSON lines, 115200 baud)

| Command | Reply |
|---|---|
| `{"command":"identity"}` | `{"type":"identity","node_id","public_key","chip","firmware",…}` |
| `{"command":"sign","challenge":"<32–128 chars>"}` | `{"type":"signature","challenge","signature"}` (signs `roint-node-challenge:<challenge>`) |
| `{"command":"configure_sensors","channels":[{"sensor":"MQ-135","pin":34}],"persist":true}` | `{"type":"status","status":"sensor_configured"}` |
| `{"command":"configure_network","ssid","password","server","interval_s":10}` | `network_configured`, then `wifi_connected` and `upload_ok` / `upload_error` statuses |
| `{"command":"forget_network"}` | `network_forgotten` |

`identity` also reports `time_synced`, `buffered_bytes`, and `hotspot`. Other statuses:
`buffering`, `backlog_sent`, `buffer_full`, `hotspot_open` (with `ssid` and `reason`),
`hotspot_closed`.

Readings look like `{"type":"reading","sensor":"MQ-135","gpio":34,"adc_raw":912,"adc_pin_mv":760,…}`.
Values are raw and uncalibrated: not ppm, AQI, or a safety alarm.

## Build

```sh
pio run                    # build both boards
pio run -e esp32-node -t upload --upload-port /dev/cu.usbserial-XXXX
```

To publish images for the browser installer, run `npm run build:firmware` in
`roint-user-dashboard` (copies them to `public/firmware/node/`).

Flashing erases the board. Wi-Fi details are stored on the board only and are never
sent to ROInt.

## Versions

Every release and what changed is in [CHANGELOG.md](CHANGELOG.md). Releases are tagged `vX.Y.Z` and
each GitHub release carries the flashable images for both boards with their SHA-256 checksums.

## Licence

[Apache-2.0](LICENSE).
