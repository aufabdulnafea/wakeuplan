# WakeUpLan

A small, secure web app to **wake**, **shut down** and **schedule** the computers on your network.
It's one Go binary (~10 MB) with no database, built with htmx and Alpine.js.

- **Wake-on-LAN**: sends magic packets to every local broadcast address, or to the one you set
- **Shutdown, restart and sleep over SSH**: uses the app's own ed25519 key. You can restrict the key to running only those commands
- **Live status**: every 2 s it tries common TCP ports, and calls a device offline only after two misses in a row. Needs no root or ICMP. While a device is waking, shutting down, restarting or going to sleep, its buttons are disabled and further actions are refused. Each device can also list service ports (shown open or closed) and link to its web page
- **Network scan**: finds machines and their MACs on the local networks. Adding one takes a click
- **Schedules**: a standard cron expression per device for waking and for shutting down
- **Users**: admins manage everything; users can only wake and shut down, and can be limited to some devices (Settings → Users). Two-factor (TOTP), sign-in with OpenID Connect or OAuth 2.0 providers (set up under Settings, linked per user under Account) and an activity log are built in
- **Two ways to run**: on the same LAN as your machines (the default), or anywhere (a VPS, behind a reverse proxy) with a ~$5 ESP32 **agent** on the LAN. You choose per device; one server can do both
- **Email**: set up your SMTP server under **Settings → Email**. Users with an email address (under **Account**) can reset a forgotten password by email and are told when their password changes. Admins can get an email for failed actions, or for all activity

## Run

```bash
docker compose up -d --build
docker compose logs wakeuplan | grep "setup code"
```

Open http://localhost:8080. Enter the **setup code** from the log and create the admin account.
The code means a stranger can't claim a new install before you do.

The container must use **host networking**, because magic packets are LAN broadcasts.
Without Docker:

```bash
go build -o wakeuplan . && ./wakeuplan -listen :8080 -data data/wakeuplan.json
```

| Flag | Default | |
|---|---|---|
| `-listen` | `:8080` | address to serve on |
| `-data` | `data/wakeuplan.json` | all state, file mode 0600 |
| `-trust-proxy` | off | trust `X-Forwarded-For`/`-Proto` from your reverse proxy |
| `-passwd NAME` | | read a new password from stdin, turn off 2FA, end sessions (creates an admin if missing) |

Locked out? Run:

```bash
echo 'a new long password' | docker compose run --rm -T wakeuplan -data /data/wakeuplan.json -passwd admin
```

- **API**: tokens (under **Account**) let scripts and Home Assistant list, wake, shut down, restart and suspend devices

## Remote networks: the ESP32 agent

Optional. If the server isn't on the same LAN as a device, put an ESP32 (ESP32, -C3 or -S3) on that LAN as an agent.
It dials out to the server over a WebSocket (`wss://your-host/agent`), so you open no ports at home. It sends the magic packets,
checks the ports, scans its /24 and relays the SSH connection; the SSH key stays on the server.

1. **Settings → Agents → Add agent**, and copy the link it shows once.
2. Flash the firmware from the [install page](https://aufabdulnafea.github.io/wakeuplan/docs/agent/) in Chrome or Edge (it also sets the Wi-Fi),
   or build it yourself: `cd esp32 && pio run -e esp32c3 -t upload`.
3. Open the agent's page (**Visit device**) and paste the link. It shows as **Online** in Settings.
4. In a device's settings, set **Reached through** to the agent. On **Scan**, pick its network.

Devices left on **This server** work as before. No Chrome? Without Wi-Fi set, the agent opens a hotspot `WakeUpLan-XXXX`
for 15 minutes (password on the serial log) with the same setup page at http://192.168.4.1. Hold **BOOT** for 5 s to reset it.
Behind nginx, pass `Upgrade`/`Connection` headers and set `proxy_read_timeout 1h` for `/agent`; Caddy and Cloudflare need nothing.

## Shutdown setup (Linux target)

1. Copy the key line from **Settings** into the SSH user's `~/.ssh/authorized_keys` on the target. Its forced command runs only
   `sudo shutdown -h now`, `sudo shutdown -r now` or `sudo systemctl suspend`, so even a leaked key can only power the machine off, restart or suspend it.
2. Allow the commands without a password: `sudo visudo -f /etc/sudoers.d/wakeuplan` and add
   `youruser ALL=(root) NOPASSWD: /usr/sbin/shutdown, /usr/bin/systemctl suspend`.
3. In the device's settings, set the **SSH user**. Fill in the restart and sleep commands to show those buttons.

Upgrading from the older key line `command="sudo shutdown -h now"`? Replace it before using restart or sleep: that line shuts the machine down whatever is asked.

The target's SSH host key is pinned on the first connection. If the key changes later, the app refuses to connect.
Windows: install OpenSSH Server and use the command `shutdown /s /t 0`.

## Schedules

Schedules use cron syntax (`minute hour day month weekday`) in the server's time zone (`TZ`). Examples:
`30 7 * * 1-5` (weekdays at 07:30), `0 23 * * *` (every night at 23:00), `@daily`.

## API

Create a token under **Account** (it needs your password and is shown once). A token acts as its user, so it sees only that user's devices,
and it works only on `/api`. Too many bad tokens from one address are blocked for 15 minutes.

```bash
curl -H "Authorization: Bearer wul_…" http://wakeuplan:8080/api/devices                  # list, with state and open ports
curl -X POST -H "Authorization: Bearer wul_…" http://wakeuplan:8080/api/devices/ID/wake  # or shutdown, reboot, sleep
```

Home Assistant:

```yaml
rest_command:
  wake_pc:
    url: http://wakeuplan:8080/api/devices/ID/wake
    method: post
    headers:
      authorization: !secret wakeuplan_bearer   # "Bearer wul_…"
```

## Security

- Passwords are stored as bcrypt hashes. Login and 2FA attempts are rate limited per IP and per account
- Sessions are HMAC-signed `HttpOnly`, `SameSite=Strict` cookies, each also listed on the server: Account shows every session and can log out any of them. Changing the password ends them all
- Provider sign-in uses the authorization code flow with PKCE and a signed state cookie. A provider account logs in only as the user who linked it, and 2FA is still asked for
- Cross-site requests are blocked with Go's `CrossOriginProtection`
- The CSP is strict and allows no inline script or style. Alpine runs from its CSP build
- No shell runs on the server: commands run only on the target, over SSH
- API tokens are stored as SHA-256 hashes, can be revoked under Account, and don't open the web UI
- The data file holds the session secret, the SSH key and the SMTP password, so it's written `0600`
- Password-reset links expire after an hour and stop working once used. They point to the address set under Settings → Email, never to the request's `Host`. The form gives the same answer for unknown accounts, and it is rate limited
- Put it behind HTTPS (Caddy, Traefik…) with `-trust-proxy` if you expose it beyond your LAN

Auth is adapted from [Upbeat](https://github.com/aufabdulnafea/upbeat).
