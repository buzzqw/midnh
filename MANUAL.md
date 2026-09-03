# MIDnH User Manual

## Overview

MIDnH is a Linux desktop application that blocks unwanted domains through one
or more layers:

- a local DNS server;
- managed entries in `/etc/hosts`;
- an optional HTTPS proxy based on mitmproxy.

You can use only one layer or combine them. Start with DNS or `/etc/hosts`;
the HTTPS proxy is intended for users who specifically need browser traffic to
be filtered through mitmproxy.

## First Start

Run the application from the project directory:

```bash
./run.sh
```

The launcher checks for PyQt6 and `requests`. It also reports missing optional
dependencies required by the MITM tunnel.

MIDnH stores downloaded lists, DNS statistics, allowlist state, and hosts
backups locally. These files are not source code and are excluded from Git.

## Block Lists

Open the **Block lists** tab to manage sources.

1. Enable or disable an individual source with its checkbox.
2. Use **Enable category** or **Disable category** to change every source in
   the selected category.
3. Select **Download active lists** to download and parse the enabled sources.
4. Use **Download + Apply** to download the lists and immediately update
   `/etc/hosts`.
5. Use **Sblocca navigazione** to remove the MIDnH-managed hosts entries and
   flush the system DNS cache without changing the configured lists.

The application combines domains from all successfully downloaded sources and
removes duplicates. A failed source does not prevent the other sources from
being used.

### Add a Source

Select **Add URL** and enter the URL of a text, hosts, wildcard, or compatible
Adblock-style domain list. You can test a configured source through its
context menu before relying on it.

## Allowlist

The **Allowlist** editor contains one domain or URL per line. An allowlisted
domain and its subdomains are never blocked by MIDnH.

For example, entering either of the following allows Reddit and its
subdomains:

```text
reddit.com
https://www.reddit.com/r/btd6/
```

URLs are converted to their domain. The `www.` prefix is treated as part of
the same website domain, so the example above is stored as `reddit.com`.

Save the allowlist after editing it. If a MIDnH block is already applied to
`/etc/hosts`, the application updates that managed block to remove matching
domains. Administrator authentication may be requested.

## Using /etc/hosts

The **Apply to /etc/hosts** action writes a clearly marked MIDnH section to
the system hosts file. It first creates a timestamped backup in
`hostsman/backups/`.

- This method applies to programs that use the system hosts resolver.
- It requires administrator authentication.
- **Sblocca navigazione** removes only the MIDnH-managed section, does not
  overwrite unrelated hosts-file entries, and flushes the DNS cache. It does
  not stop the local DNS server or MITM tunnel, which can continue filtering
  traffic while active.

Flush the system DNS cache after making changes if an application keeps using
an old resolution result.

## Local DNS Server

Open the **DNS Server** tab to run the DNS filtering layer.

1. Choose an upstream DNS provider, or add a custom IPv4 provider.
2. Select the listening port and bind address.
3. Start the server.

Port 53 is the standard DNS port and requires administrator privileges. A port
of 1024 or greater can run without them, but client devices must be configured
to query that non-standard port.

Select **Use as system DNS** only when using port 53. While the server runs,
MIDnH configures the default network interface to use `127.0.0.1` through
`resolvectl` and reverts that setting when it stops.

The statistics panel shows totals, blocked and allowed queries, transfer
counts, and recent queries. The allowlist is reloaded by the DNS server when
you save it.

## MITM Tunnel

The **MITM Tunnel** starts mitmproxy as a local regular proxy and optionally
launches Firefox, Chrome, or Chromium with a dedicated profile configured to
use it.

Before starting it, install:

```bash
# Arch Linux
sudo pacman -S mitmproxy nss

# Debian or Ubuntu
sudo apt install mitmproxy libnss3-tools
```

On first use, MIDnH generates a local mitmproxy certificate authority and
imports its certificate into the dedicated Firefox profile. Chrome and
Chromium use a dedicated user-data directory and the local proxy command-line
setting.

The tunnel reads the active downloaded lists and filters matching request
hosts. It also honors allowlist changes while it is running.

### Security Warning

An HTTPS interception proxy can inspect the traffic of browsers that trust its
certificate authority. Do not import its CA into profiles you do not intend to
proxy. Stop the tunnel when it is not needed.

## Troubleshooting

### A website is still blocked

Add its base domain to the allowlist, for example `example.com`, then save it.
If `/etc/hosts` is active, allow the application to synchronize the managed
hosts section. Restart the MITM tunnel if it was started before updating the
application itself.

### The DNS server cannot start

Check that the selected UDP port is not already in use. Port 53 is often used
by another local resolver and also needs administrator permissions.

### System DNS was not restored

Stop the server normally from the application. If the process was forcefully
terminated, run:

```bash
resolvectl revert <network-interface>
```

Replace `<network-interface>` with the interface used by the DNS server, such
as `enp3s0` or `wlan0`.

### MITM tunnel does not start

Confirm that `mitmdump` and `certutil` are available on `PATH`, then inspect
the log path displayed by the application. Select a different local proxy port
if the configured one is busy.

## Shutdown

Stop the DNS server and MITM tunnel from their respective tabs before closing
the application. Choosing **Stop everything and exit** from the tray menu also
shuts down both services.

## License

MIDnH is distributed under the [European Union Public Licence v. 1.2](LICENSE).
