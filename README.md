# MIDnH

MIDnH (Multi-layered Internet Defense & Hosts) e' un'applicazione desktop per
Linux che combina il blocco di domini pubblicitari e di tracciamento a livello
DNS, `/etc/hosts` e proxy HTTPS opzionale.

## Funzionalita'

- Gestione di blocklist pubbliche, con categorie e download automatico.
- DNS locale che inoltra le richieste a un provider configurabile e blocca i
  domini inclusi nelle liste.
- Applicazione delle liste a `/etc/hosts`, con backup e ripristino.
- Allowlist di domini che non devono essere bloccati.
- Tunnel MITM HTTPS opzionale basato su mitmproxy, con profilo browser
  dedicato e statistiche di traffico.
- Dashboard e statistiche per richieste DNS e proxy.

## Requisiti

- Linux
- Python 3.10 o successivo
- PyQt6 e `requests`
- Per il tunnel MITM: `mitmproxy` e `certutil`/NSS
- Privilegi amministrativi solo per applicare `/etc/hosts` o avviare il DNS
  sulla porta 53

Su Arch Linux:

```bash
sudo pacman -S python-pyqt6 python-requests mitmproxy nss
```

Su Debian o Ubuntu:

```bash
sudo apt install python3-pyqt6 python3-requests mitmproxy libnss3-tools
```

## Avvio

```bash
git clone https://github.com/buzzqw/midnh.git
cd midnh
./run.sh
```

Lo script verifica PyQt6 e installa `requests` via `pip` se necessario.

## Uso

1. Nel tab **Liste di blocco**, abilita le sorgenti desiderate e scaricale.
2. Usa **Applica a /etc/hosts** per il blocco a livello di sistema, oppure
   avvia il **DNS Server** e, se desiderato, impostalo come DNS di sistema.
3. Aggiungi i domini che devono restare raggiungibili nella **Allowlist**.
4. Avvia il **MITM Tunnel** solo se vuoi filtrare il traffico del browser
   dedicato anche a livello HTTPS.

Il tunnel MITM genera e installa una CA locale nel profilo browser dedicato.
Usalo solo su una macchina di cui controlli il browser e tieni presente che il
proxy puo' ispezionare il traffico HTTPS di quel profilo.

## Dati locali

Le cache delle liste, i backup di `/etc/hosts`, le statistiche DNS e le
preferenze dell'utente restano locali e sono esclusi dal repository tramite
`.gitignore`.

## Licenza

Distribuito con licenza [European Union Public Licence v. 1.2](LICENSE).
