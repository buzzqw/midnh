#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="MIDnH"
VERSION="1.0.0"

abort() { echo "ERRORE: $*" >&2; exit 1; }

echo "$APP_NAME v$VERSION — avvio..."

PARENT_DIR="$(dirname "$SCRIPT_DIR")"

# Mantieni la directory di lavoro dentro il pacchetto: eventuali percorsi
# relativi usati da dipendenze o processi avviati dall'app restano in MIDnH.
cd "$SCRIPT_DIR"
export PYTHONPATH="$PARENT_DIR${PYTHONPATH:+:$PYTHONPATH}"

# ── Python ──────────────────────────────────────────────────────────
PYTHON=""
for candidate in python3 python3.12 python3.11 python3.10 python; do
    command -v "$candidate" &>/dev/null && PYTHON="$candidate" && break
done
[ -z "$PYTHON" ] && abort "Python 3 non trovato. Installa python3."

# ── PyQt6 / deps ─────────────────────────────────────────────────────
check_import() {
    $PYTHON -c "import $1" 2>/dev/null
}

if ! check_import PyQt6; then
    echo "PyQt6 non trovato nel sistema."
    echo ""
    echo "  Debian/Ubuntu:    sudo apt install python3-pyqt6"
    echo "  Arch:             sudo pacman -S python-pyqt6"
    echo "  Fedora:           sudo dnf install python3-qt6"
    echo "  pip (venv/user):  pip3 install --user PyQt6 requests"
    echo ""
    abort "Installa PyQt6 con il comando appropriato per la tua distro."
fi

if ! check_import requests; then
    echo "requests non trovato. Lo installo via pip..."
    $PYTHON -m pip install --user requests 2>/dev/null || \
    $PYTHON -m pip install requests 2>/dev/null || \
    abort "Impossibile installare requests. Prova: pip3 install --user requests"
fi

# ── Dipendenze opzionali (MITM tunnel) ───────────────────────────────
MISSING_MITM=""
command -v mitmdump &>/dev/null || MISSING_MITM="mitmproxy"
command -v certutil   &>/dev/null || MISSING_MITM="$MISSING_MITM nss"
if [ -n "$MISSING_MITM" ]; then
    echo "Avviso: il MITM tunnel richiede $MISSING_MITM"
    echo "  Debian/Ubuntu:  sudo apt install mitmproxy libnss3-tools"
    echo "  Arch:           sudo pacman -S mitmproxy nss"
    echo "  Fedora:         sudo dnf install mitmproxy nss-tools"
    echo ""
fi

exec "$PYTHON" -m midnh.main "$@"
