# NETWATCH

[فارسی](README.fa.md)

<img width="1388" height="657" alt="Screenshot 2026-12-06 113036" src="https://github.com/user-attachments/assets/b508f099-ce5e-4b60-839e-44bfbdcaf09e" />

A self-hosted panel that collects proxy configs and subscriptions from several sources and serves them to your users as a single subscription link.

## Features

- Import from subscription URLs, `happ://` links, plain config links, base64 text, JSON (Xray / sing-box) and Clash YAML
- Supported protocols: VLESS, VMess, Trojan, Shadowsocks, ShadowsocksR, Hysteria / Hysteria2, TUIC, WireGuard, SOCKS, AnyTLS
- One subscription link per token (`/sub/<token>`), linked tokens that share a config list, optional upstream passthrough
- Automatic refresh of upstream subscriptions
- Background health checks: ping, remove configs that stay dead, restore them when they come back, cap on the number of configs
- Per-subscription limits: expiry, maximum number of devices, test mode
- Country flags (GeoIP) and renaming of configs
- Relay: exposes selected upstream configs through a local Xray VLESS + Reality inbound, with traffic quota, expiry and user limits (`/temp/<token>`)
- Admin login with remembered sessions, per-session device list, optional IP allow-list for `/admin`
- Rate limiting on the public port, daily backups of tokens and settings
- Logs of which app fetched which subscription

## Requirements

- Python 3.9+
- `flask` and `pyyaml` (see `requirements.txt`)
- `xray` / `xray.exe` next to the app, only if you want to use Relay. Get it from the [Xray-core releases](https://github.com/XTLS/Xray-core/releases)

## Run

```
pip install -r requirements.txt
python confighub.py
```

On Windows you can just start `Run_ConfigHub.bat`.

On the first start an admin password is printed in the console and saved to `data/INITIAL_PASSWORD.txt`. Change it in the settings and delete the file.

| What | Default |
| --- | --- |
| Local panel | `http://127.0.0.1:8765` |
| Public server (subscriptions, login, `/admin`) | port `53917` |

Everything the app stores lives in the `data/` folder next to it. Set the `DATA_DIR` environment variable to use another location.

Set `public_url` in the settings to the address your users can reach, otherwise generated subscription links will point to `127.0.0.1`.

## Build a single exe (Windows)

```
build_exe\Build_EXE.bat
```

The result is `dist\ConfigHub.exe`. It creates its `data\` folder next to itself.

## Project layout

```
confighub.py   server, API, background workers
sources.py     link parsing and subscription conversion
ui/            panel and login pages
build_exe/     PyInstaller spec and build script
```

## Security notes

- Do not expose the panel port (8765) to the internet. It listens on localhost only.
- Put the public port behind HTTPS (a reverse proxy) and consider setting `admin_allow_ips`.
- `data/` contains tokens and the session secret. Never commit it.
