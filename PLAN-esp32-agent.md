# Plan: ESP32 "LAN agent" for WakeUpLan behind a reverse proxy

**Short answer: yes, it's doable.** Today the Go server does all the LAN work itself: magic packets, TCP probes, the ARP scan and SSH. So it must sit on the LAN. The ESP32 becomes a small agent on the LAN that **dials out** to the server. The server can then run anywhere: a VPS, or behind Caddy, nginx or Cloudflare. No port forwarding is needed.

## Design: a dumb agent, a smart server
- The ESP32 opens one outbound `wss://your-host/agent` connection through the reverse proxy and authenticates with a per-agent token (`Authorization: Bearer`). It reconnects with backoff.
- The ESP32 does only 4 primitive things: **send a magic packet**, **TCP probe** a host:port, **ARP scan** its /24, and **relay a TCP stream**.
- **Shutdown stays on the server.** Go's `ssh.NewClientConn` runs over a `net.Conn` that the agent relays to `ip:22`. The SSH key, host-key pinning and the forced-command line in `device.go` all stay unchanged. No private key ever goes onto the ESP32.
- Protocol: JSON text frames for commands (`{id, op:"wake"|"probe"|"scan"|"dial"|"close", ...}`) and their replies. Binary frames carry relay data, prefixed with a 1-byte stream id.

## User setup (3 steps, no tools to install)
1. **Flash + Wi-Fi from the browser:** an "Install agent" button on the existing GitHub Pages site uses ESP Web Tools. The user plugs in the ESP32 by USB, and Web Serial flashes it. Improv-Serial then sends the Wi-Fi name and password over the cable, never over the air.
2. **Get a pairing code:** in the app, Settings → Agents → "Add agent". This shows a one-time **pairing link** (`https://host/agent/pair#K7QF-29XM`) as text and as a QR code. It expires after 10 minutes and is rate-limited with the existing `s.lim`.
3. **Pair:** in the same Install page, the user pastes the link, and it goes over Improv-Serial. The ESP32 calls `POST /agent/pair` over TLS. The server checks the code and burns it, then returns a long-lived random token. The device stores the token in NVS, and the agent shows as online.
- Fallback if there's no USB browser (Safari or Firefox): the ESP32 opens a setup hotspot, `WakeUpLan-XXXX`, with a WPA2 password printed on the serial log. The hotspot is only on while the device is unpaired and turns off after 15 min.
- Security: the server stores only a hash of the token. The device checks the server's TLS certificate (CA bundle, no "insecure" option). The token is shown nowhere, and an admin can revoke it in one click. Holding BOOT for 5 s wipes NVS back to setup mode. Flash encryption is optional, documented, and off by default.

## Server changes (Go)
- `store.go`: `Agent{ID, Name, TokenHash}` list in `Data`. Add `Device.Agent string` (empty = local, the current behaviour).
- New `agent.go` (~200 lines): the `/agent` WebSocket handler, connected-agent registry, request/response by id, `dial()` returning a `net.Conn`.
- `device.go`: `wake`, `alive`/`openPorts`, `scan` and the `runSSH` dial go through the agent when `d.Agent != ""`. Each is a single branch, so cron and the API keep working unchanged.
- `web.go`/`ui.html`: Settings → Agents (create, which shows the token once, then delete, with an online/offline dot). Add an agent picker on the device form and on the scan page.
- WebSocket lib: add `github.com/coder/websocket` (small, maintained). The stdlib has no WebSocket support. **Decision for you.**
- `main_test.go`: one test with a fake in-process agent covering wake, probe and an SSH relay round trip.

## Firmware (new `esp32/` folder, ESP-IDF in C, or Arduino if you prefer)
- Improv-Serial handler (Wi-Fi + one custom pairing-link command), the setup-hotspot fallback, and an NVS store. See "User setup".
- `esp_websocket_client` with TLS using the ESP-IDF CA bundle, so it works with Let's Encrypt behind any proxy.
- Wake: UDP broadcast to `x.x.x.255:9`. Probe: non-blocking `connect()` with a timeout.
- Scan: `etharp_request` per address in batches of about 8, because the lwIP ARP table is small. Read results with `etharp_find_addr`. Capped at /24 and takes ~10–20 s. No hostnames.
- Relay: up to 2 concurrent TCP streams (enough for SSH).
- Target: ESP32-C3/S3 (~$5). The Ethernet variants (WT32-ETH01, Olimex POE) are better for WoL reliability.

## Shutdown setup (one command per target, replaces today's 3 manual README steps)
- On the device form there is "Enable shutdown". It shows a one-time command, valid for 10 min, with a "view script" link next to it. Linux: `curl -fsSL https://host/enroll/K7QF-29XM | sudo sh`. Windows: an equivalent PowerShell `irm … | iex` run as admin.
- The ~30-line script (served by a new `GET/POST /enroll/{code}` in `web.go`):
  - creates a locked system user `wakeuplan` with no password and no shell login, beyond the forced command;
  - writes the existing `keyLine()` (`restrict` + forced command) to that user's `authorized_keys`;
  - writes `/etc/sudoers.d/wakeuplan`, allowing only the exact shutdown, reboot and suspend commands, then checks it with `visudo -c`;
  - POSTs the machine's SSH host key and its MAC back to the server over HTTPS.
- The server fills in SSH user, MAC and **pinned host key** on the device. That is **stronger than today's trust-on-first-use**, because the key arrives over TLS, not over the first LAN connection. It also turns on the restart and sleep buttons.
- The command works the same with or without an agent: the target talks to the server over HTTPS, and SSH runs later through the agent relay.
- Security: one-time code, burned on use and rate-limited. The script is static and readable before running. `curl https` only, no `-k`. Undo: `/enroll/remove` deletes the user and the sudoers file.
- Windows: the script enables the built-in OpenSSH Server and writes `administrators_authorized_keys` with the same forced command.

## Proxy notes
- nginx needs `proxy_set_header Upgrade/Connection` and `proxy_read_timeout 1h`. Caddy and Cloudflare work as-is. A 30 s ping keeps the connection open.

## Order
1. Server agent endpoint + fake-agent test. 2. Device routing. 3. Settings UI. 4. Firmware. 5. README section.

## Skipped / open questions
- Skipped: OTA firmware updates, several agents per device, mDNS names, Windows-specific handling (SSH already covers it).
- Questions: ESP-IDF or Arduino? Is the new WebSocket dependency OK? Should scheduled jobs and live status for remote devices also go through the agent? (Planned: yes.) Is `curl | sudo sh` enrollment acceptable to you? The alternative is a downloadable script plus a checksum.
