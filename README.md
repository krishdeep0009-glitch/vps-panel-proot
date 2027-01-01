# NVM Panel

A web panel for managing PRoot containers as lightweight VPS instances, built with Python and Flask.

> **Status:** This code has not been tested yet. Try it on a spare Linux server before relying on it.

## Features

**Users**
- Registration and login
- Dashboard, notifications, profile and VPS list
- Start, stop, restart and reinstall their own VPS
- Browser console with a separate per-VPS username and password
- Live RAM, CPU and disk usage

**Admins**
- Create, edit, suspend, expire and delete VPS
- Create, edit, suspend and delete users
- `localnode` overview with live stats and a node shell
- Panel name, logo, accent color, animated background and announcements
- Broadcast notifications, activity log, maintenance mode

## Requirements

- Linux (x86_64 or arm64), Ubuntu or Debian recommended
- Python 3.10 or newer
- `proot`, `tar`, `xz-utils`
- Internet access on the server (OS images and packages)
- Internet access in the browser (the terminal library loads from jsDelivr)

## Installation

```bash
apt update && apt install -y python3-venv proot tar xz-utils
cd /opt/nvm-panel
python3 -m venv venv
venv/bin/pip install -r requirements.txt
sudo venv/bin/python nvm.py
```

The panel listens on `127.0.0.1:5000`. To reach it from your computer:

```bash
ssh -L 5000:127.0.0.1:5000 root@YOUR_SERVER
```

Then open `http://localhost:5000`.

## First login

| Username | Password |
|---|---|
| `admin` | `admin123` |

You must change this password before you can use the panel.

## Quick start

1. Log in as admin and change the password.
2. Create a user under **User Management**, or let them register.
3. Open **Admin Dashboard** and create a VPS for that user.
4. Copy the console password. It is shown only once.
5. Wait for the status to change from `installing` to `stopped` (refresh the page).
6. Click **Start**. The first boot installs basic packages and can take a few minutes.
7. Click **Console** and sign in with the console username and password.

Notes on the console:
- The console username is a panel login for the terminal. It does **not** create a Linux user. The shell runs as root inside the VPS.
- Admins open consoles without the VPS password.
- Users can generate a new console password on their VPS page.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `NVM_HOST` | `127.0.0.1` | Listen address |
| `NVM_PORT` | `5000` | Listen port |
| `NVM_DATA` | `/var/lib/nvm-panel` (root) or `./data` | Data directory |
| `NVM_HTTPS` | unset | Set to `1` when serving over HTTPS |
| `PROOT_NO_SECCOMP` | unset | Set to `1` if VPS processes crash on start |

When running as root, do not put `NVM_DATA` inside `/root`. The unprivileged VPS users cannot access it there.

## Run as a service

Create `/etc/systemd/system/nvm-panel.service` on the host:

```ini
[Unit]
Description=NVM Panel
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/nvm-panel
ExecStart=/opt/nvm-panel/venv/bin/python /opt/nvm-panel/nvm.py
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
systemctl daemon-reload
systemctl enable --now nvm-panel
journalctl -u nvm-panel -f
```

## HTTPS with Caddy

Point your domain at the server, then use this `Caddyfile`:

```
panel.example.com {
    reverse_proxy 127.0.0.1:5000
}
```

Add `Environment=NVM_HTTPS=1` under `[Service]` and restart the panel.

Behind a proxy, every visitor appears as `127.0.0.1`. The activity log will show that address, and the failed-login limit is shared by everyone.

## Limitations

| Topic | What to expect |
|---|---|
| systemd | Emulated by a `systemctl` replacement. Only common service units work. Not available on Alpine. |
| Pterodactyl Panel | Untested. May need manual fixes. |
| Pterodactyl Wings / Docker | Not supported. PRoot cannot provide the required kernel features. |
| Networking | All VPS share the host's IP and ports. Each service needs a unique port above 1024. |
| Resource limits | RAM and disk are checked periodically. A VPS over its limit is stopped. CPU is limited to selected cores. |
| Security | PRoot is not a secure sandbox. Only give access to people you trust. |

## Backup

Stop the panel first, then archive the data directory:

```bash
systemctl stop nvm-panel
tar -czpf nvm-backup.tar.gz --numeric-owner /var/lib/nvm-panel
systemctl start nvm-panel
```

## Troubleshooting

| Problem | Solution |
|---|---|
| VPS status is `error` | Read the install log on the VPS page, then reinstall. |
| VPS stops right after starting | Add `PROOT_NO_SECCOMP=1` and restart the panel. |
| VPS keeps stopping | Check notifications. Raise the RAM or disk limit if it was exceeded. |
| Console stays disconnected | Make sure your reverse proxy passes WebSockets and the original `Host` header. |
| "Too many attempts" | Wait 5 minutes. |
| "Invalid CSRF token" | Reload the page. |

### Reset a forgotten admin password

Run this from the project folder. It prompts for a new password for the `admin` account:

```bash
sudo venv/bin/python -c "
import getpass, nvm
from werkzeug.security import generate_password_hash
pw = getpass.getpass('New password: ')
assert len(pw) >= 8, 'Use at least 8 characters'
nvm.q('UPDATE users SET password=?, ver=ver+1 WHERE username=?', (generate_password_hash(pw), 'admin'))
print('Done')
"
```

If you use a custom `NVM_DATA`, set it for this command too.

## Project structure

```
nvm-panel/
├── nvm.py              # Application, VPS runtime and console
├── requirements.txt    # Python dependencies
├── README.md
└── templates/          # Web interface
```