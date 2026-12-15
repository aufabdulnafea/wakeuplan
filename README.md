# WakeUpLan

A small, secure web app to **wake**, **shut down** and **schedule** the computers on your network.
It's one Go binary (~10 MB) with no database, built with htmx and Alpine.js.

- **Wake-on-LAN**: sends magic packets to every local broadcast address, or to the one you set
- **Shutdown over SSH**: uses the app's own ed25519 key. You can restrict the key to running only the shutdown command
- **Live status**: every 10 s it tries common TCP ports. Needs no root or ICMP
- **Network scan**: finds machines and their MACs on the local networks. Adding one takes a click
- **Schedules**: a standard cron expression per device for waking and for shutting down
- **Users**: admins manage everything; users can only wake and shut down. Two-factor (TOTP), sign-in with OpenID Connect or OAuth 2.0 providers (set up under Settings, linked per user under Account) and an activity log are built in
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

## Shutdown setup (Linux target)

1. Copy the key line from **Settings** into the SSH user's `~/.ssh/authorized_keys` on the target. The line looks like
   `restrict,command="sudo shutdown -h now" ssh-ed25519 AAAA… wakeuplan`, so even a leaked key can only power the machine off.
2. Allow the command without a password: `sudo visudo -f /etc/sudoers.d/wakeuplan` and add
   `youruser ALL=(root) NOPASSWD: /usr/sbin/shutdown`.
3. In the device's settings, set the **SSH user**.

The target's SSH host key is pinned on the first connection. If the key changes later, the app refuses to connect.
Windows: install OpenSSH Server and use the command `shutdown /s /t 0`.

## Schedules

Schedules use cron syntax (`minute hour day month weekday`) in the server's time zone (`TZ`). Examples:
`30 7 * * 1-5` (weekdays at 07:30), `0 23 * * *` (every night at 23:00), `@daily`.

## Security

- Passwords are stored as bcrypt hashes. Login and 2FA attempts are rate limited per IP and per account
- Sessions are HMAC-signed `HttpOnly`, `SameSite=Strict` cookies, each also listed on the server: Account shows every session and can log out any of them. Changing the password ends them all
- Provider sign-in uses the authorization code flow with PKCE and a signed state cookie. A provider account logs in only as the user who linked it, and 2FA is still asked for
- Cross-site requests are blocked with Go's `CrossOriginProtection`
- The CSP is strict and allows no inline script or style. Alpine runs from its CSP build
- No shell runs on the server: commands run only on the target, over SSH
- The data file holds the session secret, the SSH key and the SMTP password, so it's written `0600`
- Password-reset links expire after an hour and stop working once used. They point to the address set under Settings → Email, never to the request's `Host`. The form gives the same answer for unknown accounts, and it is rate limited
- Put it behind HTTPS (Caddy, Traefik…) with `-trust-proxy` if you expose it beyond your LAN

Auth is adapted from [Upbeat](https://github.com/aufabdulnafea/upbeat).
