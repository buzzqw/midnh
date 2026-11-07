# MIDnH

MIDnH (Multi-layered Internet Defense & Hosts) is a Linux desktop application
that combines ad and tracking-domain blocking through DNS, `/etc/hosts`, and
an optional HTTPS proxy.

## Features

- Public blocklist management, with categories and automatic downloads.
- A local DNS server that forwards requests to a configurable provider and
  blocks domains in the active lists.
- Applying lists to `/etc/hosts`, with backup and restore support.
- An allowlist for domains that must not be blocked.
- An optional mitmproxy-based HTTPS tunnel, with a dedicated browser profile
  and traffic statistics.
- Dashboard and statistics for DNS and proxy requests.

## Requirements

- Linux
- Python 3.10 or later
- PyQt6 and `requests`
- For the MITM tunnel: `mitmproxy` and `certutil`/NSS
- Administrator privileges only to update `/etc/hosts` or run DNS on port 53

On Arch Linux:

```bash
sudo pacman -S python-pyqt6 python-requests mitmproxy nss
```

On Debian or Ubuntu:

```bash
sudo apt install python3-pyqt6 python3-requests mitmproxy libnss3-tools
```

## Start

```bash
git clone https://github.com/buzzqw/midnh.git
cd midnh
./run.sh
```

The launcher checks for PyQt6 and installs `requests` through `pip` if needed.

## Usage

1. In the **Block lists** tab, enable the desired sources and download them.
2. Use **Apply to /etc/hosts** for system-wide blocking, or start the
   **DNS Server** and optionally set it as the system DNS resolver.
3. Add domains that must remain reachable to the **Allowlist**.
4. Start the **MITM Tunnel** only when you want the dedicated browser's HTTPS
   traffic to be filtered too.

The MITM tunnel generates and installs a local CA in the dedicated browser
profile. Use it only on a machine whose browser you control: the proxy can
inspect that profile's HTTPS traffic.

## Local Data

List caches, `/etc/hosts` backups, DNS statistics, and user preferences remain
local and are excluded from the repository through
`.gitignore`.

## License

Distributed under the [European Union Public Licence v. 1.2](LICENSE).

---

## ❤️ Sostieni il progetto / Support the project

Se questo progetto ti è utile, puoi offrirmi un caffè su Ko-fi o con PayPal:
ogni contributo aiuta a mantenerlo vivo e aggiornato.

If you find this project useful, you can buy me a coffee on Ko-fi or via PayPal —
every contribution helps keep it alive.

[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/buzzqw)
[![PayPal](https://img.shields.io/badge/PayPal-Donate-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://paypal.me/buzzqw)
