import hashlib
import os
import re
import shutil
import subprocess
import time
import threading
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from urllib.error import URLError

from PyQt6.QtCore import QObject, pyqtSignal

APP_DIR = Path(__file__).resolve().parent
HOSTSMAN_DIR = APP_DIR / "hostsman"
LEGACY_HOSTSMAN_DIR = APP_DIR.parent / "hostsman"

# Mantiene i dati creati dalle versioni precedenti, che li salvavano nella
# directory padre del pacchetto.
if not HOSTSMAN_DIR.exists() and LEGACY_HOSTSMAN_DIR.exists():
    try:
        shutil.copytree(LEGACY_HOSTSMAN_DIR, HOSTSMAN_DIR)
    except OSError:
        pass

LISTS_CONF = HOSTSMAN_DIR / "lists.conf"
ALLOWLIST_FILE = HOSTSMAN_DIR / "allowlist.txt"
CUSTOM_FILE = HOSTSMAN_DIR / "custom_domains.txt"
TMP_DIR = HOSTSMAN_DIR / "tmp"
BACKUP_DIR = HOSTSMAN_DIR / "backups"
HOSTS_FILE = "/etc/hosts"
REDIRECT_IP = "0.0.0.0"


def normalize_domain(value: str) -> str:
    """Converte un dominio o URL nell'hostname usato dal DNS."""
    value = str(value).strip().lower()
    if not value or value.startswith("#"):
        return ""

    try:
        parsed = urlsplit(value if "://" in value else f"//{value}")
        domain = parsed.hostname or ""
    except ValueError:
        return ""

    domain = domain.rstrip(".")
    # www e' solo un hostname convenzionale: autorizzare un URL web deve
    # autorizzare anche il dominio che puo' ricevere redirect o API correlate.
    return domain[4:] if domain.startswith("www.") else domain

for d in [TMP_DIR, BACKUP_DIR]:
    d.mkdir(parents=True, exist_ok=True)

RE_IP_HOSTS = re.compile(r'^\d+\.\d+\.\d+\.\d+\s+')
RE_VALID_DOMAIN = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)+[a-zA-Z]{2,}$')
RE_IP_ONLY = re.compile(r'^\d+\.\d+\.\d+\.\d+$')
SKIP_NAMES = {"localhost", "localhost.localdomain", "local", "broadcasthost",
              "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
              "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"}

DEFAULT_LISTS_CONF = """\
### UBOCK ORIGIN OFFICIAL
https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt
https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt
https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt
https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt
### EASYLIST
https://easylist.to/easylist/easylist.txt
### ADBLOCK DNS
https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild2_small.txt
### 1HOSTS
https://badmojr.github.io/1Hosts/Lite/hosts.txt
### STEVENBLACK
https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
### HAGEZI
https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light.txt
https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt
### HAGEZI SPECIALIZED
https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium.txt
### MALWARE / PHISHING
https://urlhaus.abuse.ch/downloads/hostfile/
"""

if not LISTS_CONF.exists():
    LISTS_CONF.write_text(DEFAULT_LISTS_CONF, encoding="utf-8")


def flush_dns_cache() -> tuple[bool, str]:
    """Tenta di svuotare la cache DNS di sistema.

    Usa il comando di flush senza riavviare servizi di rete.
    Ritorna (ok, comando_riuscito) — comando vuoto se nessuno ha funzionato.
    """
    commands = [
        ["resolvectl", "flush-caches"],
        ["systemd-resolve", "--flush-caches"],
    ]
    for cmd in commands:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                return True, " ".join(cmd)
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            continue
    return False, ""


class BlocklistEngine(QObject):
    progress = pyqtSignal(int)
    status = pyqtSignal(str)
    log = pyqtSignal(str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)
    domains_changed = pyqtSignal(int)
    allowlist_changed = pyqtSignal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._lock = threading.Lock()
        self._domains: set[str] = set()
        self._custom_domains: set[str] = set()
        self._allowlist: set[str] = set()
        self._active_urls: list[str] = []
        self._busy = False
        self._catalog: list[dict] = []
        self._load_allowlist()
        self._load_custom()
        self.refresh_catalog()

    @property
    def busy(self):
        return self._busy

    @property
    def count(self):
        with self._lock:
            return len(self._domains)

    @property
    def allowlist_count(self):
        with self._lock:
            return len(self._allowlist)

    @property
    def custom_count(self):
        with self._lock:
            return len(self._custom_domains)

    @property
    def active_urls(self):
        with self._lock:
            return list(self._active_urls)

    @property
    def catalog(self):
        return list(self._catalog)

    def is_blocked(self, domain: str) -> bool:
        domain = domain.lower().rstrip(".")
        with self._lock:
            if self._allowlist and self._matches_allowlist(domain):
                return False
            return self._matches_domain(domain)

    def is_allowed(self, domain: str) -> bool:
        domain = domain.lower().rstrip(".")
        with self._lock:
            return bool(self._allowlist and self._matches_allowlist(domain))

    def _matches_domain(self, domain: str) -> bool:
        if domain in self._domains:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in self._domains:
                return True
        return False

    def _matches_allowlist(self, domain: str) -> bool:
        if domain in self._allowlist:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in self._allowlist:
                return True
        return False

    def _load_allowlist(self):
        if ALLOWLIST_FILE.exists():
            values = ALLOWLIST_FILE.read_text("utf-8").splitlines()
            normalized = self._normalize_allowlist(values)
            with self._lock:
                self._allowlist = normalized
            # Riscrive anche eventuali URL presenti da versioni precedenti.
            self._persist_allowlist(normalized)

    def _load_custom(self):
        if CUSTOM_FILE.exists():
            with self._lock:
                for line in CUSTOM_FILE.read_text("utf-8").splitlines():
                    d = line.strip().lower().rstrip(".")
                    if d and not d.startswith("#") and "." in d:
                        self._custom_domains.add(d)
                        self._domains.add(d)

    def refresh_catalog(self):
        self._catalog = self.parse_lists_conf()
        self.log.emit(f"Catalogo aggiornato: {len(self._catalog)} voci.")

    def parse_lists_conf(self) -> list[dict]:
        if not LISTS_CONF.exists():
            return []

        entries = []
        category = "General"
        pending_label = None

        with open(LISTS_CONF) as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue

                if line.startswith("### "):
                    category = line[4:].strip()
                    pending_label = None
                    continue

                if line.startswith("#"):
                    body = line.lstrip("#").strip()
                    if body.startswith("http://") or body.startswith("https://"):
                        entries.append({
                            "id": hashlib.md5(body.encode()).hexdigest()[:10],
                            "name": pending_label or self._friendly_name(body),
                            "category": category,
                            "url": body,
                            "enabled": False,
                        })
                        pending_label = None
                    elif body:
                        pending_label = body
                    continue

                if line.startswith("http://") or line.startswith("https://"):
                    entries.append({
                        "id": hashlib.md5(line.encode()).hexdigest()[:10],
                        "name": pending_label or self._friendly_name(line),
                        "category": category,
                        "url": line,
                        "enabled": True,
                    })
                    pending_label = None

        return entries

    @staticmethod
    def _friendly_name(url: str) -> str:
        parts = url.rstrip("/").split("/")
        return "/".join(parts[-2:]) if len(parts) >= 2 else url

    def toggle_source(self, source_id: str) -> bool:
        if not LISTS_CONF.exists():
            return False

        content = LISTS_CONF.read_text("utf-8")
        for entry in self._catalog:
            if entry["id"] == source_id:
                url = entry["url"]
                enabled_now = entry["enabled"]

                escaped = re.escape(url)
                if enabled_now:
                    pattern = r'^(?!#)(.*' + escaped + r'.*)$'
                    replacement = r'#\1'
                else:
                    pattern = r'^#(.*' + escaped + r'.*)$'
                    replacement = r'\1'

                content, subs = re.subn(pattern, replacement, content,
                                        flags=re.MULTILINE)
                if subs == 0:
                    return False
                LISTS_CONF.write_text(content, "utf-8")
                self.refresh_catalog()
                return True
        return False

    def add_source(self, url: str):
        url = url.strip()
        if not url.startswith("http"):
            return
        with open(LISTS_CONF, "a") as f:
            f.write("\n" + url + "\n")
        self.refresh_catalog()

    def remove_source(self, source_id: str):
        entry = next((e for e in self._catalog if e["id"] == source_id), None)
        if not entry:
            return
        content = LISTS_CONF.read_text("utf-8")
        url = entry["url"]
        pattern = r'^#?' + re.escape(url) + r'\s*$'
        content = re.sub(pattern, '', content, flags=re.MULTILINE)
        LISTS_CONF.write_text(content, "utf-8")
        self.refresh_catalog()

    def save_sources_state(self):
        content = LISTS_CONF.read_text("utf-8")
        LISTS_CONF.write_text(content, "utf-8")

    def get_active_urls_from_conf(self) -> list[str]:
        return [e["url"] for e in self._catalog if e["enabled"]]

    def download_and_parse(self):
        if self._busy:
            self.error.emit("Operazione gia in corso.")
            return

        urls = self.get_active_urls_from_conf()
        if not urls:
            self.error.emit("Nessuna lista attiva!")
            return

        self._busy = True
        total = len(urls)

        with self._lock:
            self._active_urls = []
            self._domains = set(self._custom_domains)

        results = {}
        try:
            TMP_DIR.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self.error.emit(f"Permesso negato su {TMP_DIR}.")
            self._busy = False
            return

        for i, url in enumerate(urls):
            name = re.sub(r'[^a-zA-Z0-9._-]', '_',
                          url.split("/")[-1] or f"list_{i}")
            dest = TMP_DIR / name
            self.status.emit(f"[{i+1}/{total}] {url}")
            self.log.emit(f"Download: {url}")

            try:
                req = Request(url, headers={"User-Agent": "MIDnH/1.0"})
                with urlopen(req, timeout=60) as resp:
                    content = resp.read().decode("utf-8", errors="ignore")
                dest.write_text(content, "utf-8")
                parsed = self._parse_text(content)
                with self._lock:
                    self._domains.update(parsed)
                    self._active_urls.append(url)
                results[url] = {"ok": True, "domains": len(parsed),
                                "bytes": len(content)}
                self.log.emit(f"  OK: {len(parsed)} domini ({len(content)} byte)")
            except Exception as e:
                results[url] = {"ok": False, "error": str(e)}
                self.log.emit(f"  ERRORE: {e}")

            self.progress.emit(int((i + 1) / total * 100))

        ok_count = sum(1 for r in results.values() if r["ok"])
        fail_count = total - ok_count

        output = TMP_DIR / "all_parsed.txt"
        with self._lock:
            sorted_domains = sorted(self._domains)
        output.write_text("\n".join(sorted_domains), "utf-8")

        self._busy = False
        self.domains_changed.emit(len(self._domains))
        self.finished.emit({
            "total": len(self._domains),
            "ok": ok_count,
            "fail": fail_count,
            "custom": len(self._custom_domains),
            "allowlisted": len(self._allowlist),
            "output": str(output),
            "results": results,
        })

    def _parse_text(self, content: str) -> set[str]:
        domains = set()
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("!") or line.startswith("["):
                continue
            if line.startswith("@@") or line.startswith("/"):
                continue

            domain = ""
            if line.startswith("||") and "^" in line:
                domain = self._parse_adblock(line)
            elif RE_IP_HOSTS.match(line):
                for part in line.split()[1:]:
                    d = part.lower().rstrip(".")
                    if RE_VALID_DOMAIN.match(d):
                        domains.add(d)
                continue
            elif line.startswith("*."):
                domain = line[2:].lower().rstrip(".")
            elif RE_VALID_DOMAIN.match(line):
                domain = line.lower().rstrip(".")
            elif line.startswith("||"):
                d = line[2:]
                for c in " ^$|":
                    idx = d.find(c)
                    if idx != -1:
                        d = d[:idx]
                if d.startswith("*."):
                    d = d[2:]
                d = d.lower().rstrip(".")
                if RE_VALID_DOMAIN.match(d):
                    domains.add(d)
                continue

            if domain:
                domain = domain.lower().rstrip(".")
                if domain in SKIP_NAMES or RE_IP_ONLY.match(domain):
                    continue
                if RE_VALID_DOMAIN.match(domain):
                    domains.add(domain)

        return domains

    @staticmethod
    def _parse_adblock(line: str) -> str:
        line = line[2:]
        domain = ""
        for c in line:
            if c in ("^", "$", "/", " ", "|", "~"):
                break
            domain += c
        if domain.startswith("*."):
            domain = domain[2:]
        return domain if "." in domain else ""

    def get_allowlist(self):
        with self._lock:
            return sorted(self._allowlist)

    @staticmethod
    def _normalize_allowlist(domains) -> set[str]:
        normalized = set()
        for value in domains:
            d = normalize_domain(value)
            if d and "." in d:
                normalized.add(d)
        return normalized

    def _persist_allowlist(self, domains: set[str]):
        ALLOWLIST_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = ALLOWLIST_FILE.with_suffix(".tmp")
        with open(tmp, "w") as f:
            f.write("# Allowlist - domains never blocked\n")
            for d in sorted(domains):
                f.write(d + "\n")
        os.replace(tmp, ALLOWLIST_FILE)

    def set_allowlist(self, domains) -> bool:
        """Sostituisce allowlist su disco e nell'engine attivo."""
        normalized = self._normalize_allowlist(domains)
        with self._lock:
            changed = normalized != self._allowlist
            self._allowlist = normalized
            remaining = set(self._allowlist)
        self._persist_allowlist(remaining)
        if changed:
            self.allowlist_changed.emit(len(remaining))
        return changed

    def add_allow(self, domain: str) -> bool:
        normalized = self._normalize_allowlist([domain])
        if not normalized:
            return False
        domain = next(iter(normalized))
        with self._lock:
            if domain in self._allowlist:
                return False
            self._allowlist.add(domain)
            remaining = set(self._allowlist)
        self._persist_allowlist(remaining)
        self.allowlist_changed.emit(len(remaining))
        return True

    def remove_allow(self, domain: str) -> bool:
        domain = domain.strip().lower().rstrip(".")
        with self._lock:
            if domain not in self._allowlist:
                return False
            self._allowlist.discard(domain)
            remaining = set(self._allowlist)
        self._persist_allowlist(remaining)
        self.allowlist_changed.emit(len(remaining))
        return True

    def get_custom_domains(self):
        with self._lock:
            return sorted(self._custom_domains)

    def add_custom(self, domain: str) -> bool:
        domain = domain.strip().lower().rstrip(".")
        if not domain or "." not in domain:
            return False
        with self._lock:
            if domain in self._custom_domains:
                return False
            self._custom_domains.add(domain)
            self._domains.add(domain)
            remaining = sorted(self._custom_domains)
        with open(CUSTOM_FILE, "w") as f:
            f.write("# Custom domains to block\n")
            for d in remaining:
                f.write(d + "\n")
        self.domains_changed.emit(len(self._domains))
        return True

    def remove_custom(self, domain: str) -> bool:
        domain = domain.strip().lower().rstrip(".")
        with self._lock:
            if domain not in self._custom_domains:
                return False
            self._custom_domains.discard(domain)
            self._domains.discard(domain)
            remaining = sorted(self._custom_domains)
        with open(CUSTOM_FILE, "w") as f:
            f.write("# Custom domains to block\n")
            for d in remaining:
                f.write(d + "\n")
        self.domains_changed.emit(len(self._domains))
        return True

    def write_manifest(self, manifest_path: str) -> int:
        urls = self.get_active_urls_from_conf()
        count = 0
        with open(manifest_path, "w") as mf:
            for url in urls:
                name = re.sub(r'[^a-zA-Z0-9._-]', '_',
                              url.split("/")[-1] or f"list_{hash(url)}")
                dest = TMP_DIR / name
                if dest.exists():
                    mf.write(str(dest) + "\n")
                    count += 1
        return count
