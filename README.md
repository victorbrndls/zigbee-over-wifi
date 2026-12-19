# zigbee-over-wifi (`zrel-esp`)

Extend an existing Zigbee mesh (such as Zigbee2MQTT / Home Assistant) across a LAN or WAN—including over a bare cellular phone hotspot—using two **ESP32-S3 + ESP32-C6** hardware pairs linked by an encrypted **TLS-PSK** TCP tunnel (**ZREL** — *Zigbee Radio Extension Link*).

- **Keep existing pairings & entities:** Move already-paired Zigbee devices to a remote site while keeping your coordinator (e.g., Sonoff USB dongle + Zigbee2MQTT) at the main site—no re-pairing or recreating Home Assistant entities required.
- **Standard Zigbee Routers:** Both ESP32-S3 nodes join the coordinator's PAN as standard Zigbee Routers (`ZREL` / `ESP32-S3-Router`).
- **Zero ESP-IDF patches:** Intercepts `esp_radio_spinel_*` C symbols via GCC linker wrapping (`-Wl,--wrap=...`) to bridge two routers over IP while keeping 802.15.4 MAC ACKs and retries local on each ESP32-C6 radio coprocessor.
- **Hardened WAN transport:** TLS 1.2 PSK mutual authentication and AEAD encryption, authenticate-before-replace with a short handshake timeout, bounded frame queues, and discard-on-disconnect so outage-queued commands never execute after reconnect.

---

## Architecture & Topology

```mermaid
flowchart LR
    Coord["Coordinator\n(e.g., Zigbee2MQTT)"] <-->|"802.15.4 RF"| C6A["Site A\nESP32-C6 (RCP)"]
    C6A <-->|"UART1 Spinel\n(Host ↔ RCP)"| S3A["Site A\nESP32-S3 (Router / TLS-PSK Server)"]
    S3A <==>|"Bidirectional TLS-PSK TCP Tunnel"| S3B["Site B\nESP32-S3 (Router / TLS-PSK Client)"]
    S3B <-->|"UART1 Spinel\n(Host ↔ RCP)"| C6B["Site B\nESP32-C6 (RCP)"]
    C6B <-->|"802.15.4 RF"| Dev["Remote Zigbee Devices\n(Mains, Battery, New Joins)"]
```

- **Host / RCP per site (`wifi/` + `zigbee/`):** Each ESP32-S3 runs the Zigbee Router stack (`esp-zigbee-lib` / `esp-zboss-lib` in `ZB_RADIO_MODE_UART_RCP` mode) and controls its local ESP32-C6 802.15.4 Radio Co-Processor over `UART1` via Spinel.
- **Server / Client tunnel (`wifi/`):** Both ESP32-S3 boards are configured side-by-side in `wifi/main/board_config.h` (`TCP Server` for Site A, `TCP Client` for Site B) and selected with a single `#define ZREL_FLASH_SERVER true/false` toggle (or built in parallel via `wifi/tools/idf-role.ps1`).

---

## How It Works

### Spinel Radio Hook (`wifi/main/radio_hook.c`)

- Wraps `esp_radio_spinel_set_callbacks`, `esp_radio_spinel_set_panid`, `esp_radio_spinel_set_short_address`, `esp_radio_spinel_set_extended_address`, `esp_radio_spinel_receive`, `esp_radio_spinel_transmit`, `esp_radio_spinel_radio_update`, and `esp_radio_spinel_radio_process` at link time (`wifi/main/CMakeLists.txt`).
- **Unicast forwarding:** Intercepts frames addressed to the remote peer's Zigbee short or extended address and sends them over the tunnel, synthesizing a local MAC ACK when the tunnel is up (or `NO_ACK` when down).
- **Broadcast mirroring & loop prevention:** Mirrors outgoing broadcasts across the tunnel and suppresses reflected or duplicate broadcasts using a 64-entry ring buffer with a `2000 ms` deduplication window.
- **Non-blocking RX injection:** Wakes the Zigbee task's `select()` mainloop via `eventfd` when tunneled frames arrive and delivers them through the registered `receive_done` callback.
- **ESP-IDF v5.5.1 `RadioSpinel::Receive()` race workaround:** Defers `esp_radio_spinel_receive()` calls while an RF transmission is in flight until `transmit_done` or `transmit_failed` fires, preventing cleared `mTxRadioTid` state during commissioning/TCLK exchange.

### Encrypted Tunnel (`wifi/main/tunnel.c`)

- **Binary framing:** Length-checked packets (`"ZR"` magic, protocol version `1`) carrying `HELLO` (PAN ID, channel, short address, IEEE extended address), `PEER_INFO` (firmware role, version, partition, capabilities), `PING`/`PONG` keepalives, `ZIGBEE_FRAME` PSDUs, `DIAG_REQ`/`DIAG_RESP` health snapshots, and `OTA_*` relay frames.
- **TLS 1.2 PSK:** Uses mbedTLS with `MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (fallback `MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256`) for mutual authentication and transport encryption.
- **Authenticate-before-replace:** Incoming sockets must complete the TLS-PSK handshake within `ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS` (default `5000 ms`) before promoting or replacing an active peer connection, so unauthenticated port scans cannot disrupt a live session.
- **Bounded queues & stale-frame discard:** TX and RX queues are bounded (`ZREL_TUNNEL_QUEUE_DEPTH`, default `16`) and flushed on disconnect. The client re-resolves `ZREL_CLIENT_SERVER_HOST` on every reconnect to stay resilient to DDNS IP updates.

---

## Hardware & Wiring

You need **two ESP32-S3 boards** (16 MB flash, e.g., ESP32-S3-N16R8 / DevKitC-1) and **two ESP32-C6 boards**—one S3+C6 pair per site.

| Board | Firmware | Flash | UART1 (Spinel Link) | Console / Flashing | Notes |
| --- | --- | --- | --- | --- | --- |
| **ESP32-S3** | `wifi/` | 16 MB | `TX = GPIO17`, `RX = GPIO18`, `460800` baud | `UART0` / USB | Onboard WS2812 RGB LED on `GPIO48` (`GPIO38` on DevKitC-1 v1.1). |
| **ESP32-C6** | `zigbee/` | — | `RX = GPIO4`, `TX = GPIO5`, `460800` baud | `UART0` / USB | Onboard WS2812 RGB LED on `GPIO8` (`ZREL_RCP_STATUS_LED_GPIO`); Wi-Fi/BLE coexistence disabled (`CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`). |

**Crossed UART1 wiring for each S3–C6 pair (3.3 V logic):**

- `S3 GPIO17 (TX)` → `C6 GPIO4 (RX)`
- `S3 GPIO18 (RX)` ← `C6 GPIO5 (TX)`
- `S3 GND` ↔ `C6 GND`

Keep USB cables/power separate from the UART1 wires so each board retains its `UART0` USB console for flashing and serial logs.

---

## Repository Structure

```text
zigbee-over-wifi/
├── wifi/                        # ESP32-S3 firmware (Zigbee Router + Spinel hook + TLS-PSK tunnel + OTA)
│   ├── .vscode/
│   │   └── tasks.json           # VS Code tasks for Server/Client USB flash & OTA push
│   ├── main/
│   │   ├── zrel_wifi.c          # Wi-Fi STA setup, reconnects, eventfd, task startup
│   │   ├── zigbee_router.c      # ESP-Zigbee Router stack & neighbor/route logging
│   │   ├── radio_hook.c         # -Wl,--wrap Spinel tap, virtual unicast/broadcast forwarding
│   │   ├── tunnel.c             # TLS-PSK TCP server/client, framing, keepalives, OTA relay
│   │   ├── ota.c                # A/B OTA flash writer & embedded role descriptor validation
│   │   ├── ota_http.c           # Site A LAN HTTP server (/diag, /ota/status, /ota/local, /ota/remote)
│   │   ├── diag.c               # Local/remote health counters & recent error ring buffer
│   │   ├── status_led.c         # RMT WS2812B status LED driver
│   │   ├── zrel_config.h        # Active-board config resolver & compile-time checks
│   │   ├── board_config.h.example
│   │   └── wifi_secrets.h.example
│   ├── tools/
│   │   ├── idf.ps1              # Invoke ESP-IDF idf.py without shell activation
│   │   ├── idf-role.ps1         # Build/flash isolated build-server/ and build-client/ trees
│   │   └── ota.ps1              # Build, validate, and push OTA updates to Site B / Site A
│   ├── partitions.csv           # otadata + ota_0 (3M) + ota_1 (3M) + pinned zb_storage/zb_fct
│   └── sdkconfig.defaults
├── zigbee/                      # ESP32-C6 firmware (OpenThread 802.15.4 UART Spinel RCP)
│   ├── main/
│   │   ├── zrel_zigbee_rcp.c    # RCP initialization & mainloop
│   │   ├── zrel_zigbee_rcp.h
│   │   ├── rcp_status.c         # Non-blocking otPlatRadio wrap status monitor
│   │   ├── status_led.c         # RMT WS2812B status LED driver
│   │   └── Kconfig.projbuild
│   └── sdkconfig.defaults
└── LICENSE
```

---

## Getting Started (Build & Flash)

### Prerequisites

- **ESP-IDF `>= 5.5.0`** (tested with **v5.5.1**).
- `espressif/esp-zigbee-lib` and `espressif/esp-zboss-lib` (`~1.6.0`, tested with **1.6.9**) are downloaded automatically by the IDF Component Manager from [`wifi/main/idf_component.yml`](wifi/main/idf_component.yml).

> **Windows note:** If you use the VS Code ESP-IDF extension on Windows, you can run `.\tools\idf.ps1 ...` inside `wifi/` or `zigbee/` instead of activating an `idf.py` shell manually.

### 1. Flash Both ESP32-C6 Boards (RCP)

```bash
cd zigbee
idf.py set-target esp32c6
idf.py build flash monitor
```

### 2. Create `wifi/main/wifi_secrets.h` and `wifi/main/board_config.h`

Copy [`wifi/main/wifi_secrets.h.example`](wifi/main/wifi_secrets.h.example) to `wifi/main/wifi_secrets.h` (gitignored via `*_secrets.h`):

```c
#pragma once

/* Home / server-site Wi-Fi credentials */
#define ZREL_WIFI_SSID "your-home-ssid"
#define ZREL_WIFI_PASSWORD "your-home-password"

/*
 * Optional phone hotspot / client-site Wi-Fi credentials.
 * When building the Client role (ZREL_FLASH_SERVER false in board_config.h,
 * or idf-role.ps1 client) and both macros are defined, zrel_wifi.c connects
 * using these instead of ZREL_WIFI_SSID/PASSWORD.
 */
#define ZREL_CLIENT_WIFI_SSID "your-hotspot-ssid"
#define ZREL_CLIENT_WIFI_PASSWORD "your-hotspot-password"

/*
 * TLS-PSK identity and 16-64 byte hex pre-shared key (recommend 32 bytes /
 * 64 hex chars, e.g. `openssl rand -hex 32`). Must match on both S3s.
 */
#define ZREL_TUNNEL_PSK_ID "zrel-v1"
#define ZREL_TUNNEL_PSK "replace-with-64-hex-chars"
```

Copy [`wifi/main/board_config.h.example`](wifi/main/board_config.h.example) to `wifi/main/board_config.h` (gitignored) and keep both boards' settings side-by-side (`ZREL_SERVER_*`, `ZREL_CLIENT_*`, and shared parameters).

### 3. Build & Flash Both ESP32-S3 Roles

Choose whichever workflow fits what you're doing:

1. **VS Code Tasks (recommended on Windows — zero toggling):**
   - Open the Command Palette (`Ctrl+Shift+B` for build/flash tasks, or `Tasks: Run Task` for all tasks) and pick **Wi-Fi: Build, Flash & Monitor — Server (Site A)** or **Client (Site B)** (defined in [`wifi/.vscode/tasks.json`](wifi/.vscode/tasks.json)). Both read from the same `board_config.h` and `wifi_secrets.h` without editing `ZREL_FLASH_SERVER`.

2. **PowerShell CLI (`wifi/tools/idf-role.ps1`):**
   - Build or flash both roles into separate `build-server/` and `build-client/` directories from the **same** `board_config.h` + `wifi_secrets.h` without flipping `ZREL_FLASH_SERVER`:

```powershell
cd wifi
.\tools\idf-role.ps1 server build
.\tools\idf-role.ps1 client build

# Flash Site A (TCP Server) and Site B (TCP Client) over USB once for the OTA partition table:
.\tools\idf-role.ps1 server -p COM_A flash monitor
.\tools\idf-role.ps1 client -p COM_B flash monitor
```

3. **Single-toggle USB flash (ESP-IDF extension buttons or plain `idf.py build flash`):**
   - Flip `#define ZREL_FLASH_SERVER true` (Site A / Server) or `false` (Site B / Client) at the top of `wifi/main/board_config.h` — all other values for both boards stay preserved and only the active board's credentials/host are compiled into `zrel_wifi.bin`.
   - Build and flash as usual (e.g., ESP-IDF sidebar buttons, `idf.py build flash monitor`, or `.\tools\idf.ps1 build flash monitor`).

Alternatively, with an active ESP-IDF shell, pass `-B build-server -DZREL_ROLE_OVERRIDE=1` (or `2` for client).

---

## OTA Firmware Updates (ESP32-S3)

Both S3s use two `3 MB` OTA slots (`ota_0` / `ota_1` in [`wifi/partitions.csv`](wifi/partitions.csv)) with `zb_storage` and `zb_fct` pinned at fixed offsets (`0x620000` / `0x624000`) so Zigbee pairings survive all updates. Site A runs an unauthenticated LAN HTTP server (`ZREL_SERVER_OTA_HTTP_PORT`, default `8080`; **do not port-forward this port on your router**) and relays Site B updates over the existing TLS-PSK tunnel—working even when Site B is behind CGNAT or a phone hotspot without needing Site B's IP.

Every `zrel_wifi.bin` embeds its compiled role (`server` vs. `client`), so `/ota/local` and `/ota/remote` reject mismatched binaries before erasing flash.

You can trigger OTA or inspect diagnostics directly from VS Code (`Tasks: Run Task` → **Wi-Fi OTA: Status / Client / Server / Both**, **Wi-Fi: Diagnostics (Site A & Site B)**) or via [`wifi/tools/ota.ps1`](wifi/tools/ota.ps1) (set `ZREL_SERVER_OTA_HOST` in `wifi/main/board_config.h` to skip the LAN IP prompt):

```powershell
# Check status, query diagnostics, push Site B (remote), push Site A (local), or update both in sequence:
.\wifi\tools\ota.ps1 status
.\wifi\tools\ota.ps1 diag
.\wifi\tools\ota.ps1 remote
.\wifi\tools\ota.ps1 local
.\wifi\tools\ota.ps1 both
```

Or with raw `curl`:

```bash
# 1. Check current slots, firmware versions, and Site B tunnel/FW status (or query live diagnostics):
curl http://<site-a-lan-ip>:8080/ota/status
curl http://<site-a-lan-ip>:8080/diag

# 2. Update Site B (remote) first through the TLS-PSK tunnel:
curl -X POST --data-binary @wifi/build-client/zrel_wifi.bin http://<site-a-lan-ip>:8080/ota/remote

# 3. Verify Site B reconnected on the new slot, then update Site A (local):
curl http://<site-a-lan-ip>:8080/ota/status
curl -X POST --data-binary @wifi/build-server/zrel_wifi.bin http://<site-a-lan-ip>:8080/ota/local
```

---

## Pairing & Deployment

1. **Initial Zigbee join (within coordinator RF range):** Enable Permit Join on your Zigbee coordinator (e.g., Zigbee2MQTT) and power on both S3+C6 pairs within RF range. Each joins the PAN as a Zigbee Router (`ZREL` / `ESP32-S3-Router`) and persists its network state in `zb_storage` across reboots.
2. **WAN / Phone Hotspot setup (Site A router):**
   - Assign Site A's ESP32-S3 a static DHCP lease on your home router.
   - Forward an external TCP port on your router to Site A's `ZREL_SERVER_TUNNEL_PORT` (`54321` by default).
   - Configure a DDNS hostname pointing to your home WAN IP so PPPoE/DHCP IP renewals do not require reflashing Site B.
   - Test WAN connectivity from cellular data / a phone hotspot rather than home Wi-Fi (many consumer routers do not support NAT loopback).
3. **Remote deployment:** Move Site B's S3+C6 pair and your already-paired Zigbee devices to the remote location. Once Site B associates with the remote Wi-Fi or phone hotspot and completes the TLS-PSK handshake, both routers establish a neighbor link over the tunnel and forward Zigbee traffic transparently—supporting mains-powered devices, battery sensors, and commissioning new devices through the tunnel.

---

## Status LEDs

### ESP32-S3 (`wifi/main/status_led.c`)

The onboard WS2812B LED reflects Wi-Fi state:

| Pattern | Meaning |
| --- | --- |
| Blinking blue | Connecting / scanning for Wi-Fi |
| Steady green | Connected to Wi-Fi (IPv4 acquired) |
| Steady red | Disconnected or IP lost (exponential backoff `2 s → 4 s → 8 s`, capped at `ZREL_WIFI_RETRY_INTERVAL_SEC`, default `12 s`) |
| Off | Idle / uninitialized |

### ESP32-C6 (`zigbee/main/status_led.c` & `zigbee/main/rcp_status.c`)

The onboard WS2812B LED reflects 802.15.4 RCP and Spinel host state:

| Pattern | Meaning |
| --- | --- |
| Blinking amber (`500 ms`) | RCP ready, waiting for the ESP32-S3 host over `UART1` Spinel |
| Blinking blue (`300 ms`) | ESP32-S3 host linked; scanning / steering for a Zigbee PAN (not yet joined) |
| Steady green | Host linked and joined to a Zigbee PAN (valid PAN ID & short address) |
| Brief cyan flash (`50 ms` on green) | 802.15.4 RF TX/RX frame activity while joined (`ZREL_RCP_STATUS_LED_ACTIVITY_FLASH`) |
| Steady red | RCP/radio init or mainloop fault, radio disabled, or host silent > `ZREL_RCP_HOST_TIMEOUT_SEC` (`60 s`) |
| Off | Uninitialized or disabled (`ZREL_RCP_STATUS_LED_GPIO = -1`) |

---

## Configuration Reference (`wifi/main/board_config.h`)

| Option | Default | Description |
| --- | --- | --- |
| `ZREL_FLASH_SERVER` | `true` | Active board toggle (`true` = Site A Server, `false` = Site B Client). Overridden by `idf-role.ps1`. |
| `ZREL_TUNNEL_ENABLED` | `true` | Set `false` to build a standalone Zigbee router without the TCP tunnel. |
| `ZREL_SERVER_STATUS_LED_GPIO` | `48` | Site A onboard WS2812/SK6812 RGB LED GPIO (`48` or `38`). |
| `ZREL_SERVER_TUNNEL_PORT` | `54321` | Site A TCP tunnel listen port. |
| `ZREL_SERVER_OTA_HTTP_ENABLED` | `true` | Enable Site A LAN HTTP server (`GET /diag`, `GET /ota/status`, `POST /ota/local`, `POST /ota/remote`). |
| `ZREL_SERVER_OTA_HTTP_PORT` | `8080` | LAN HTTP OTA server port on Site A (do not port-forward on WAN). |
| `ZREL_SERVER_OTA_HOST` | `""` | Site A LAN IP read by `wifi/tools/ota.ps1` (script helper, not compiled into firmware; prompts when empty). |
| `ZREL_CLIENT_STATUS_LED_GPIO` | `48` | Site B onboard WS2812/SK6812 RGB LED GPIO (`48` or `38`). |
| `ZREL_CLIENT_SERVER_HOST` | `"your-ddns-or-wan-ip"` | Site A IPv4 address or DDNS hostname (Client role). |
| `ZREL_CLIENT_TUNNEL_PORT` | `54321` | Site B target TCP port (router forwarded WAN port or LAN port). |
| `ZREL_CLIENT_RECONNECT_MS` | `1000` | Client initial reconnect backoff (exponential with jitter). |
| `ZREL_CLIENT_RECONNECT_MAX_MS` | `15000` | Client maximum reconnect backoff cap. |
| `ZREL_WIFI_RETRY_INTERVAL_SEC` | `12` | Maximum Wi-Fi reconnect backoff cap in seconds (`2 s → 4 s → 8 s → cap`). |
| `ZREL_ZB_RCP_UART_PORT` | `1` | Spinel UART peripheral (`UART1`, keeping `UART0` for USB console). |
| `ZREL_ZB_RCP_UART_RX_PIN` / `TX_PIN` | `18` / `17` | S3 GPIOs wired to C6 TX (`GPIO5`) and RX (`GPIO4`). |
| `ZREL_ZB_RCP_UART_BAUD_RATE` | `460800` | Spinel UART baud rate (must match `zigbee/`). |
| `ZREL_ZB_CHANNEL_MASK` | `0x07FFF800` | Primary 2.4 GHz channel mask (all channels 11–26 by default). |
| `ZREL_ZB_MAX_CHILDREN` | `10` | Maximum Zigbee child/end-device entries per router. |
| `ZREL_RADIO_HOOK_TRACE` | `false` | Log parsed 802.15.4 headers and hook TX/RX events. |
| `ZREL_TUNNEL_TLS_PSK` | `true` | Enable TLS 1.2 PSK encryption and mutual authentication. |
| `ZREL_TUNNEL_HANDSHAKE_TIMEOUT_MS` | `5000` | Timeout before dropping unauthenticated/stalled incoming sockets. |
| `ZREL_TUNNEL_KEEPALIVE_MS` | `5000` | Application-level `PING` keepalive interval. |
| `ZREL_TUNNEL_TIMEOUT_MS` | `15000` | Peer inactivity timeout before closing the tunnel socket. |
| `ZREL_TUNNEL_QUEUE_DEPTH` | `16` | Bounded TX/RX Zigbee frame queue depth (flushed on disconnect). |
| `ZREL_TUNNEL_STATS_INTERVAL_SEC` | `30` | Periodic tunnel stats log interval (`0` disables). |

### Zigbee RCP (`zigbee/` `menuconfig`)

| Option | Default | Description |
| --- | --- | --- |
| `ZREL_RCP_UART_PORT` | `1` | Spinel UART peripheral (`UART1`, keeping `UART0` for USB console). |
| `ZREL_RCP_UART_RX_PIN` / `TX_PIN` | `4` / `5` | C6 GPIOs wired to S3 TX (`GPIO17`) and RX (`GPIO18`). |
| `ZREL_RCP_UART_BAUD_RATE` | `460800` | Spinel UART baud rate (must match `wifi/`). |
| `ZREL_RCP_STATUS_LED_GPIO` | `8` | Onboard WS2812/SK6812 RGB LED GPIO (`-1` disables). |
| `ZREL_RCP_STATUS_LED_ACTIVITY_FLASH` | `y` | Briefly flash cyan on 802.15.4 RF TX/RX frames while joined. |
| `ZREL_RCP_HOST_TIMEOUT_SEC` | `60` | Seconds of Spinel host silence before flagging Error (`0` disables). |

---

## Notes

- **Wi-Fi regulatory domain:** [`wifi/main/zrel_wifi.c`](wifi/main/zrel_wifi.c) sets `esp_wifi_set_country_code("BR", true)` (including 2.4 GHz channels 12/13). Update this country code if operating in another regulatory domain.
- **Secrets & generated config:** [`.gitignore`](.gitignore) excludes `*_secrets.h`, `board_config.h`, `sdkconfig`, `sdkconfig.old`, `build/`, `build-*/`, and `managed_components/` so credentials, WAN IPs, and PSKs are never committed.

---

## References

- [Espressif Zigbee Gateway Example](https://github.com/espressif/esp-zigbee-sdk/tree/main/examples/zigbee_gateway)
- [ESP-IDF OpenThread RCP Example (`ot_rcp`)](https://github.com/espressif/esp-idf/tree/master/examples/openthread/ot_rcp)
- [Spinel Raw Radio Interface](https://software-dl.ti.com/simplelink/esd/simplelink_cc13xx_cc26xx_sdk/6.20.00.29/exports/docs/thread/doxygen/openthread/html/spinel_8h.html)
- [Silicon Labs Zigbee Fundamentals and MAC Acknowledgments](https://docs.silabs.com/zigbee/latest/zigbee-fundamentals/01-overview)
- [SMLIGHT ZREL Topology](https://smlight.tech/products/zrel)

---

## License

Released under the [MIT License](LICENSE).
