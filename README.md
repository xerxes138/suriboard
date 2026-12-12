# Suricata Dashboard

A lightweight web dashboard for Suricata (IPS/IDS) on a Raspberry Pi, similar in spirit to Pi-hole.

> **Unofficial project:** this dashboard is not part of the [Suricata](https://suricata.io/) project and is not affiliated with or endorsed by the Open Information Security Foundation (OISF). Suricata itself is not included and has to be installed separately.

- **Backend:** Python 3, standard library only (no `pip install`). It reads `eve.json` and `fast.log` incrementally every few seconds, aggregates the data in SQLite and serves a JSON API.
- **Frontend:** React (with htm instead of JSX) and Chart.js. All libraries are bundled in `frontend/vendor/`, so there is **no build step**. Only the Pi itself needs internet access, to download threat feeds (optional, see below).
- **Language:** the web interface is available in German and English. The **EN/DE** button at the top right (also on the login page) switches the language; on first visit the browser language decides. The choice is stored per browser. UI labels are quoted below in German with the English label where it helps. Command line tools and log messages are in German.

![Overview](docs/screenshots/overview.png)

<table>
<tr>
<td><a href="docs/screenshots/live.png"><img src="docs/screenshots/live.png" alt="Live view"></a><br><sub>Live view: devices and their current connections</sub></td>
<td><a href="docs/screenshots/alert-details.png"><img src="docs/screenshots/alert-details.png" alt="Alert details"></a><br><sub>Alert details with reputation and eve.json context</sub></td>
</tr>
<tr>
<td><a href="docs/screenshots/block-rule.png"><img src="docs/screenshots/block-rule.png" alt="Create blocking rule"></a><br><sub>Creating a blocking rule from an alert</sub></td>
<td><a href="docs/screenshots/devices.png"><img src="docs/screenshots/devices.png" alt="Devices"></a><br><sub>Own names and MAC vendors for local devices</sub></td>
</tr>
</table>

<sub>Screenshots from a test instance with generated demo data.</sub>

## Features

- **Overview („Übersicht“):** connections over time, stacked by application protocol (tls, dns, quic …) or transport protocol (TCP/UDP), switchable between flows and bytes. Plus key figures, an alert timeline and top lists (clients, destinations, ports, DNS queries, TLS SNI, HTTP hosts).
- **Alerts** (from `fast.log` or eve.json): a filterable list (search, IP, SID, blocked only) with action (blocked / would block / allowed) and severity.
- **Signatures („Signaturen“):** alerts grouped by rule (SID), with hit count, example connections and first-seen time. Signatures that appear for the first time within the last 24 h get a **NEU** (new) badge.
- **Mark as harmless („Harmlos“):** one click (with an optional note) hides the SID everywhere, including future hits, e.g. apt updates or Discord. What is left is new or potentially dangerous. The mark can be removed at any time.
  - **Harmless in context („Nur in diesem Zusammenhang“):** a signature can also be marked as harmless only for certain peers, e.g. *ET INFO Packed Executable Download* only when the download comes from Windows Update. The condition is one of: a known update/system service (or any of them), a network operator (ASN, e.g. AS8075 Microsoft), a domain including subdomains, or an IP address/network. Other alerts of the same signature stay visible. A context rule **never** applies when one of the addresses is on a block list or rated suspicious. The dialog shows how many alerts of the last 30 days the rule would hide before you save it; the rules are listed on the Signatures tab under „Harmlos mit Kontext“.
- **Block („Sperren …“):** create a Suricata drop/reject rule straight from an alert or a signature, written to your own rules file (e.g. `local.rules`). See [Own blocking rules](#own-blocking-rules-localrules).
- **Alert details with eve.json context:** clicking an alert („Details“ or the signature) shows what eve.json contains around the alert:
  - **This connection:** all events with the same flow ID or the same IPs, ports and protocol (alert, flow, tls, http, fileinfo …).
  - **Name resolution:** DNS answers for the IPs involved. Host names (from DNS, TLS SNI and HTTP) are shown right next to each IP.
  - **Other events between the two hosts** and **other peers** of the IPs, to find further affected devices.
  - The time window can be set from ±1 min to −30/+60 min. Every event can be expanded and copied as JSON.
- **Copy to clipboard:** the ⧉ icon next to every IP copies it (alert list, signatures, details). The details also offer „Beide IPs“ (both IPs), „Zusammenfassung“ (alert as text), SID and flow ID.
- **Reputation (threat feeds):** public block lists are downloaded automatically and stored in `data/feeds/`. Every alert gets a rating of the external IP, so false positives such as Windows Update can be told apart from real hits quickly:
  - **⚠ Blockliste** (red, block list): the IP is on Spamhaus DROP, Feodo Tracker or ET Compromised, or one of its host names is on the HaGeZi Threat Intelligence list.
  - **! auffällig** (orange, suspicious): the IP is a known scanner/attacker (IPsum, CINS Army, blocklist.de) or a Tor exit node.
  - **✓ bekannter Dienst** (green, known service): a host name of the IP belongs to an update or system service (Windows Update, Microsoft Defender, Apple, Debian, Ubuntu, Raspberry Pi, Mozilla, Steam …) and there is no block list hit. Very likely a false positive.
  - **verbreitet** (common): host name is in the Tranco top 100,000. Only a hint.
  - **unbekannt** (unknown): only the network operator is shown (e.g. "AS8075 Microsoft", from iptoasn.com).

  Host names come from DNS answers, TLS SNI and HTTP Host in eve.json. The dashboard remembers which names belong to which IP while reading.
  - The **alert list** has a reputation column and a filter, e.g. "hide known services" or "block list hits only".
  - The **details** of an alert show the rating with its reasons, network operator and all host names.
  - On the **overview**, a tile counts open alerts with a block list hit.
  - The **Threat-Feeds** tab shows the state of every feed and has a lookup for IPs, domains, JA3/JA4 fingerprints, certificate SHA1s, file hashes and MAC addresses. Feeds can be disabled or refreshed there.
  - Further lists: **abuse.ch SSLBL** certificate fingerprints, **URLhaus** (malware hosts) and **MalwareBazaar** (malware file hashes), HaGeZi lists of **new DGA domains** and (optional, large) **newly registered domains**, and HaGeZi lists of **DNS-over-HTTPS resolvers**. A DoH resolver is not rated as bad; it gets a „DoH“ badge and is used to detect devices that bypass the local DNS.
  - URLhaus and MalwareBazaar have needed a free **abuse.ch Auth-Key** since October 2026. Sign in at [auth.abuse.ch](https://auth.abuse.ch/), create a key and enter it in the Threat-Feeds tab (or as `abusech_auth_key` in `config.json`). Without a key these two feeds are skipped; everything else works.
- **Live view („Live“):** shows the devices on the network and their current connections as a graph, updated every second. The view is off until you start it with the switch.
  - Blue circles are local devices. The name comes from DHCP, otherwise the IP is shown; the number inside is the number of connections. The small dots are the peers. Their colour shows the reputation, the label shows domain, protocol/port and network operator. Purple diamonds are multicast/broadcast (mDNS, SSDP …).
  - On an alert, device and peer get a pulsing red ring and the signature is shown at the dot. Such connections stay visible for at least 2 minutes.
  - After the last activity a connection stays for the **hold time** (10 s to 5 min) and then fades out, so the graph does not flicker. New activity makes the edge light up briefly. Dashed edges are incoming connections.
  - Edges show what is happening: for DNS the most recently queried domain (`DNS example.org +3`), for TLS and HTTP the requested host name (SNI or Host header). A new request is highlighted in blue for a moment. When space is tight, edge labels are hidden; hovering or clicking a dot shows the labels of its edges. If the same name is already shown at the target dot, it is not repeated on the edge.
  - Clicking a dot opens its details: connections, services, host names, DNS queries, alerts and reputation. The rest of the graph fades out and the view zooms to the dot and its neighbours (focus mode); clicking empty space shows everything again. Dots can be dragged; zoom with the mouse wheel or +/−; ⤢ fits the view again.
  - **Three views:** *Graph* (force layout), *Columns* (devices on the left, peers on the right, sorted so that as few edges as possible cross; the mouse wheel scrolls, Ctrl+wheel zooms) and *Table* (sortable list of all connections).
  - **Grouping by domain:** peers of the same registered domain (e.g. several `*.apple.com` servers) are combined into one dot with a counter. Double-click it or use „Show individually“ in the details to expand it. Peers with an alert or a bad rating are never grouped.
  - **New destinations:** a peer that a device contacts for the first time (domain or country, according to the behaviour profile of the anomaly detection) gets a yellow dot and a „new: …“ label. „New“ means first seen in the last 24 hours, and only for devices known for at least two days.
  - **Events** next to the graph: a running list of new connections and alerts, filterable by all / new / alerts. Clicking an entry selects the peer.
  - **Search** for IP, name, MAC, domain or network operator: matches get a ring, Enter selects the first one.
  - **Pause and rewind:** while paused, a slider steps back through the last 5 minutes the view was open.
  - Filters: only connections with alerts, show/hide LAN-internal connections, multicast/broadcast and DNS, group domains on/off. The header shows a small graph of the events per second.
- **Search („Suchen“, field at the top right):** one search over everything the dashboard has stored. It recognises IP addresses, domains, MAC addresses, ports (`udp/19300`, `19300`), SIDs, hashes/fingerprints and free text (device, signature, certificate, file and program names) and shows per topic what is known: rating, local device, traffic over time, regular connections, devices that used a domain or port (behaviour profiles), alerts, anomalies, host names, certificates, files, fingerprints and the programs behind a connection (osquery). Below that it reads the raw events from `eve.json`: only the hours in which the term was seen according to the database (at most 128 MB and 10 s per search), or the newest 64 MB if there are none, with a summary of the connections and the local devices involved. The ⌕ icon next to IP addresses (alerts, report, beaconing) starts a search directly.
- **Network performance („Netzperformance“):** how much data flows where, how fast the line answers and where the bottleneck is, as a graph like the live view: devices on the left, the router, the line to the provider in the middle, the destination networks on the right. See [Network performance](#network-performance).
- **Devices („Geräte“):** your own names for local devices. They appear in alerts, top lists, alert details and the live view, where a device can also be named directly in the detail panel.
  - If the **MAC address** is known, the name is tied to it. It survives a new IP from DHCP and applies to all of the device's addresses, including IPv6. Without a MAC the name is tied to the IP.
  - MAC addresses come from the `ether` field in eve.json (set `ethernet: yes` for the `eve-log` in `suricata.yaml`, Suricata 7+) and from DHCP events, which also provide the host name the device reports itself. That name is shown as long as no own name is set.
  - Devices without a DHCP host name get their name from **reverse DNS**. The dashboard asks the DNS server of the machine it runs on, so that should be the one that knows your local names (usually the router or Pi-hole). Automatically generated names such as `PC-192-168-178-20` are ignored. Can be turned off with `"reverse_dns": false`.
  - Priority: name of the MAC > name of the IP > DHCP host name > reverse DNS.
  - The **vendor** of a device is derived from its MAC address (Wireshark's `manuf` list, refreshed monthly), e.g. „Espressif“ for many IoT plugs or „Raspberry Pi Trading“. Random (locally administered) MAC addresses, as used by phones for Wi-Fi privacy, have no vendor and are shown as such in the lookup.
  - Devices can also be added by hand via MAC or IP before they first appear.
- **Agents (osquery):** on Linux, Windows and macOS computers, [osquery](https://osquery.io/) can report the open connections together with the program behind them. The alert details then show which process opened the connection (name, path, command line, SHA256 of the program, checked against MalwareBazaar). See [osquery agents](#osquery-agents).
- **Anomalies („Anomalien“):** the dashboard learns the normal behaviour of every local device and warns about significant deviations, e.g. data exfiltration, scans, new destination countries or services. See [Anomaly detection](#anomaly-detection).
- **Fingerprints:** all TLS/QUIC fingerprints seen (JA3, JA3S, JA4, JA4S), checked against public lists. See [TLS fingerprints](#tls-fingerprints-ja3--ja4). Below them:
  - **TLS certificates („TLS-Zertifikate“):** server certificates checked against the abuse.ch SSLBL list and for anomalies: self-signed, expired, not yet valid, or issued within the last 3 days. See [Certificates, files and sensor](#certificates-files-and-sensor).
  - **Transferred files („Übertragene Dateien“):** files Suricata saw in unencrypted connections (HTTP, SMB, FTP, SMTP …), with their SHA256 checked against MalwareBazaar.
- **Report („Bericht“):** summary of the last 7 or 30 days: connections and data, open/harmless/blocked alerts, block list hits, anomalies, new devices and signatures, devices that bypass the local DNS, regular connections, data volume per device and packet loss. Can be sent as a weekly report, see [Notifications](#notifications).
- **Status:** state of the Suricata sensor (packets per second, packet loss, TCP gaps, memory limits), read progress of the log files, database size, event types. If Suricata loses more than 1 % of the packets within an hour, a banner on every page warns about it.
- **Settings („Einstellungen“):** change the paths to `eve.json` and `fast.log`, the alert source and the rules paths in the browser, manage users, enable HTTPS, set up notifications, export/import user data (see [Backup, restore and update](#backup-restore-and-update)).
- **Notifications („Benachrichtigungen“):** alerts with a block list hit, anomalies and a weekly report to your phone via [ntfy](https://ntfy.sh) or any webhook. See [Notifications](#notifications).
- **Login:** like Pi-hole, the dashboard is password protected. Any number of users with the role **Administrator** or **Nur lesen** (read only). See [Login and users](#login-and-users).
- **HTTPS** with an automatically generated certificate or your own (e.g. Let's Encrypt), see [HTTPS](#https).
- Light and dark mode, automatic refresh every 30 s, works on phones.

## Installation on the Raspberry Pi

```bash
# copy the folder to the Pi, e.g.:
scp -r suricata-dashboard pi@raspberrypi:/tmp/
ssh pi@raspberrypi
sudo mv /tmp/suricata-dashboard /opt/

# test run (sudo for read access to /var/log/suricata)
cd /opt/suricata-dashboard
sudo ./start.sh
```

Then open it in a browser on another machine: **http://<pi-ip>:8080**

On first start the dashboard creates the user **admin** with a random password (like Pi-hole does on installation). The password is printed to the log and stored in `data/initial-admin-password.txt`:

```bash
sudo cat /opt/suricata-dashboard/data/initial-admin-password.txt
# or set your own right away:
sudo ./users.sh passwd admin
```

After the first login with the random password the dashboard asks for a new password and deletes the file.

The only requirement is `python3`, which is preinstalled on Raspberry Pi OS. Minimum versions: Python 3.9 and SQLite 3.24.

### Run as a service (starts automatically)

```bash
sudo cp /opt/suricata-dashboard/suricata-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now suricata-dashboard
journalctl -u suricata-dashboard -f      # follow the log
```

If the dashboard should not run as root, set `User=pi` and `SupplementaryGroups=adm` in the unit. That group must be allowed to read the logs; check with `ls -l /var/log/suricata`. Note that writing to `/etc/suricata/rules/local.rules` and reloading Suricata (see [Own blocking rules](#own-blocking-rules-localrules)) then needs extra permissions.

## Log file paths

If the logs are not in `/var/log/suricata`, change the paths in the dashboard under **Einstellungen** (settings):

- Input fields for `eve.json` and `fast.log`. While typing, the dashboard checks whether the file exists and is readable.
- **Dateien automatisch suchen** (search files): searches common locations (`/var/log`, `/opt`, `/home`, `/mnt`, `/media`, `/srv`, `/data` …) up to 4 levels deep.
- **Speichern** (save): applies the new paths immediately, without a restart, and writes them to `data/settings.json`.

The correct path is in `/etc/suricata/suricata.yaml` under `default-log-dir`. If the dashboard cannot find a log file, it shows a notice at the top with a button to fix the paths.

## Own blocking rules (local.rules)

Alerts and signatures have a **Sperren …** (block) button for administrators. It opens a dialog that creates a rule for your own rules file and can tell Suricata to reload its rules right away. Three kinds of rules are available:

| Kind | Rule |
|---|---|
| **Signatur blockieren** (block signature) | A copy of the original rule with action `drop` or `reject`, a new SID from the local range (1000000–1999999) and `rev:1`. The original rule is looked up by its SID in all `*.rules` files of the rules directory. The original rule stays as it is and keeps alerting; the copy blocks in addition. |
| **IP-Adresse sperren** (block IP) | `drop ip any any <> <IP> any`: all traffic from and to the address. External addresses are preselected; for a local address the dialog warns that the device loses all connectivity. |
| **Domain sperren** (block domain) | Three rules (DNS query, TLS SNI, HTTP Host) with `dotprefix; content:".example.com"; endswith; nocase`, so the domain and all of its subdomains are blocked. Domain suggestions come from the host names known for the IPs of the alert. |

- **drop** discards the packets silently; **reject** also sends a TCP reset or ICMP error, so programs fail fast instead of waiting for a timeout.
- The dialog shows a preview of the exact rule text before anything is written.
- Rules created by the dashboard carry `metadata: created_by suricata_dashboard` plus a comment line with date and reason. Only these rules can be disabled (commented out) or deleted in the dashboard; other lines in the file are never changed.
- The **Signaturen** tab lists your own rules („Eigene Blockier-Regeln“) with buttons to disable, enable and delete them and to reload Suricata. Signatures with an own rule get a badge.
- Before every change, a copy of the rules file is saved as `data/local.rules.bak`.
- Your own rules are part of the user data export and the automatic backups. On import, missing rules are appended (existing lines are never touched).

**Settings („Einstellungen → Suricata-Regeln“):**

| Setting | Default | Purpose |
|---|---|---|
| Rules directory | `/var/lib/suricata/rules` | Where the official/external rules live (suricata-update writes `suricata.rules` here). Used to look up the original rule text. |
| Own rules file | `/etc/suricata/rules/local.rules` | The file the dashboard writes to. Must end in `.rules`. It is created if missing. |
| suricata.yaml | `/etc/suricata/suricata.yaml` | Only read, to check whether your rules file is actually loaded. |
| Reload | `suricatasc` | `suricatasc` runs `suricatasc -c reload-rules` and then reports any rules Suricata rejected (`ruleset-failed-rules`). `usr2` sends SIGUSR2 to the Suricata process (errors only show up in `suricata.log`). `none` leaves reloading to you. |

**Important: Suricata only loads rule files listed under `rule-files` in `suricata.yaml`.** If your rules file is missing there, the dashboard shows a warning with the snippet to add:

```yaml
rule-files:
  - suricata.rules
  - /etc/suricata/rules/local.rules
```

Relative names are resolved against `default-rule-path` (usually `/var/lib/suricata/rules`), so use the full path for a file in `/etc/suricata/rules`. suricata-update does not modify `suricata.yaml`, so the entry stays. Restart Suricata once after adding it (`sudo systemctl restart suricata`).

**Further requirements and limits:**
- `drop` and `reject` only take effect when Suricata runs as an **IPS** (inline, e.g. with NFQUEUE or AF_PACKET in IPS mode). In pure IDS mode these rules only generate alerts. The dashboard shows a hint as long as it has never seen a blocked alert.
- Reloading with `suricatasc` needs the unix socket (`unix-command: enabled: yes` in `suricata.yaml`, the default on Debian/Raspberry Pi OS). Writing the rules file and reloading need root, which is the default in the provided systemd unit.
- Reloading a large rule set can take a while on a Pi. The dashboard runs it in the background and shows the result.
- Blocking an IP of a CDN (Cloudflare, Akamai …) can block many unrelated sites. Prefer blocking a domain or a signature in that case.

## Login and users

Without logging in you only see the login page; all pages and API calls are locked.

| Role | May |
|---|---|
| **Administrator** | everything: mark alerts as harmless, create blocking rules, name devices, toggle threat feeds, settings, manage users, HTTPS |
| **Nur lesen** (read only) | view all data but change nothing. The settings tab is hidden. |

- **Manage users:** tab **Einstellungen → Benutzer**: add, change role, set a new password (optionally forcing a change at next login), log out, delete. The last administrator can neither be deleted nor demoted.
- **Own password:** click the user name at the top right → „Passwort ändern“ (change password). All other sessions of that account are ended.
- **Sessions:** without „Angemeldet bleiben“ (stay logged in) a session expires after 12 h of inactivity, with it after 30 days. The cookie is `HttpOnly` and `SameSite=Strict`, plus `Secure` with HTTPS.
- **Protection against password guessing:** after 5 failed attempts the IP is locked for 30 s; every further lock doubles (at most 15 min). Failed attempts are logged.
- **Passwords** are stored as PBKDF2-SHA256 (200,000 iterations, salted) in `data/suricata.db`. The file is therefore only readable by its owner.

**On the command line** (e.g. if you forgot the password):

```bash
cd /opt/suricata-dashboard
sudo ./users.sh list                     # list users
sudo ./users.sh passwd admin             # set password (creates the user if missing)
sudo ./users.sh add anna --role viewer   # add user (admin or viewer)
sudo ./users.sh role anna admin          # change role
sudo ./users.sh del anna                 # delete user
sudo ./users.sh logout-all               # end all sessions
```

If you do not want a login (e.g. because a reverse proxy handles it), set `"auth": false` in `config.json`. Then everyone on the network has full access, and the dashboard shows a warning at the top.

## HTTPS

Under **Einstellungen → HTTPS**, turn on „HTTPS verwenden“ (use HTTPS) and click „Speichern und neu starten“ (save and restart). The dashboard

1. creates a **self-signed certificate** in `data/tls/` (valid for 10 years, for the host name, `<hostname>.local` and all IPs of the Pi; needs the `openssl` program, present on Raspberry Pi OS),
2. restarts itself and then runs at **https://<pi-ip>:8443**,
3. redirects `http://<pi-ip>:8080` there automatically (can be turned off).

Because the certificate is self-signed, the browser warns on the first visit ("connection not private"). Choose **Advanced → Proceed** once. To be sure, compare the SHA-256 fingerprint in the browser with the one in the settings. If the Pi's IP changes, „Zertifikat neu erzeugen“ (regenerate certificate) creates a matching one.

**Your own certificate** (e.g. Let's Encrypt or your own CA) goes into `config.json`:

```json
"https": true,
"https_cert": "/etc/letsencrypt/live/pi.example.org/fullchain.pem",
"https_key": "/etc/letsencrypt/live/pi.example.org/privkey.pem",
"https_self_signed": false
```

If HTTPS cannot be set up at start (certificate missing or broken), the dashboard keeps running unencrypted on `listen_port` for safety. The reason is shown in the log and in the settings, so you do not lock yourself out.

To use ports 443/80 instead of 8443/8080: `"https_port": 443, "listen_port": 80`. This works when the service runs as root (the default in the provided unit).

## osquery agents

Suricata sees every connection, but not which program on a device opened it. [osquery](https://osquery.io/) (Linux, Windows, macOS) can answer that. The dashboard speaks osquery's TLS protocol itself, so no further server is needed:

- osquery enrolls with a shared **enroll secret**, fetches its configuration from the dashboard and sends its results back.
- Every agent runs these queries: open sockets with process (every 10 s), SHA256 of running programs, network addresses, listening ports and system info.
- The endpoints (`/osquery/enroll`, `/osquery/config`, `/osquery/log`) run on a **separate HTTPS port** (default 8444) that knows nothing else. Distributed (ad-hoc) queries are not offered, so the dashboard cannot run anything on the devices.
- The port uses the certificate from `https_cert`/`https_key` (created self-signed if missing), even if the dashboard itself runs on plain HTTP.

**Setup:** in the **Agents** tab, turn on „osquery-Agents annehmen“ (accept osquery agents) and save. The dashboard restarts. Then the tab shows the steps for Linux, Windows and macOS:

1. Install osquery ([osquery.io/downloads](https://osquery.io/downloads)).
2. Save the dashboard certificate as `dashboard.pem` and the enroll secret as `enroll_secret` in the osquery directory (`/etc/osquery/`, `C:\Program Files\osquery\` or `/var/osquery/`).
3. Save the generated `osquery.flags` there. Enter the address the agents use to reach the Pi first: osquery checks it against the certificate.
4. Start the service (`sudo systemctl enable --now osqueryd`, `Restart-Service osqueryd` or `sudo osqueryctl start`).

**What you get:**

- The **alert details** show „Prozess auf dem Gerät“ (process on the device). The match uses IPs and ports of the alert. If only the same destination from the same device was seen a few minutes before or after, the process is marked as „wahrscheinlich“ (probable).
- The **Agents** tab lists the agents with system, addresses and last contact. For each agent it shows the connections per program with reputation, and the listening ports.

**Limits:** connections shorter than the 10 s query interval can be missing. osquery has to run as root/administrator (as the installed service does), otherwise it only sees its own processes. Phones and other devices without osquery are covered by the network data only. Connections are kept for `osquery_retention_days` (default 7).

## Anomaly detection

The dashboard builds a behaviour profile for every device on the local network. After a learning phase it warns when a device deviates significantly. It does not use an "AI" model but simple rules: every warning can be explained with concrete numbers ("sent 200 MB in one hour, previously at most 25 KB").

**What is observed** (from `flow`, `dns` and `tls` events):
- per hour: connections, bytes sent and received, external peers, local devices contacted, distinct destination ports, DNS queries, failed DNS queries (NXDOMAIN) and how many of them look randomly generated
- what a device "knows": destination ports on the internet, protocols, destination countries (via the IP→network operator table), domains (from DNS and TLS SNI), services used in the LAN and services reachable from outside

A device is its MAC address if known and not shared by several IPs, otherwise its IPv4 address. That way the profile survives a new IP from DHCP. IPv6 addresses without a known MAC are ignored because privacy addresses change daily.

**Learning phase:** `anomaly_learning_days` days (default 7) since first seen, including at least 3 active days. The „Anomalien“ tab shows the progress per device.

**Warnings:**

| Kind | When | Severity |
|---|---|---|
| Volume | An hourly value is above 3× the 99th percentile and above 1.2× the maximum of the last 14 days, and above a minimum (e.g. 50 MB sent, 10 local devices, 30 ports). Examples: data exfiltration, network or port scan, DNS flood | medium/high |
| New | A service newly reachable from outside, a new service in the LAN, a new destination port, a new destination country, a new protocol or a new domain. Only reported when the device rarely shows something new in that category. A smart plug suddenly contacting a new country triggers a warning, a laptop with new domains every day does not. | low to high |
| Time of day | Significant activity at an hour when the device was never active in the past weeks (only for devices that are not active around the clock) | low |
| DNS bypass | The device uses DNS past the local resolver: a DNS server on the internet (port 53), DNS-over-TLS (port 853) or a known DNS-over-HTTPS resolver (by TLS SNI or IP list). Reported once per destination, **also during the learning phase**. Useful next to a Pi-hole: which device resolves past it? | medium |
| DGA | At least 10 failed DNS queries (NXDOMAIN) within one hour for random-looking domain names, typical of malware with a domain generation algorithm. The names are judged by length, entropy, vowels, runs of consonants and digits. No learning phase needed. (Domains that resolve and are on the HaGeZi DGA list are rated „auffällig“ by the reputation instead.) | medium, high from 40 |
| Beaconing | A device contacts the same external peer at very regular intervals: at least 10 connections over at least one hour, interval at least 10 s, at least 80 % of the gaps matching (missed contacts allowed). Malware checks in with its command-and-control server like this. Peers that are a known service or in the Tranco top list are ignored, since updates and cloud services do the same. The „Anomalien“ tab also lists all regular connections of the last 24 h. | low, medium/high with a bad reputation |
| Malware lists | A TLS certificate on the SSLBL list or a transferred file on MalwareBazaar (last 2 days) | high |

**In the „Anomalien“ tab:**
- open warnings with their reasons; admins can mark them as done („erledigt“) or choose „nicht mehr melden“ (stop reporting, e.g. "new domain" for the laptop)
- list of all devices with learning status
- a profile per device: active hours, the last 48 hours, typical values (median, 99 %, maximum) and everything it knows

The number on the tab shows open warnings. New warnings are also logged (`journalctl -u suricata-dashboard`). Mutes are part of the backed-up user data.

**Phone notifications (optional):** new warnings from severity `anomaly_notify_min_severity` (default `medium`) can be sent to your phone, see [Notifications](#notifications).

**Limits:**
- The dashboard learns what was normal during the learning phase. If a device was already compromised then, that counts as normal.
- Devices whose traffic Suricata does not see (e.g. on the same switch segment without a mirror port) have no or only a partial profile.
- Updates, new apps or holidays occasionally cause warnings. That is what "done" and "stop reporting" are for.

## Network performance

The „Netzperformance“ tab shows the traffic of the chosen period (5 min to 24 h) as a graph:

- **Devices** (left) with download and upload rate, the share of the line they use and, with ping enabled, their latency. Dashed purple edges are transfers inside the LAN.
- **Router** and **provider** with their latency. The router's address is the default gateway of the Pi; the provider is the first router outside your private networks on the way to the internet.
- **The line to the provider** (middle) as a pipe with two lanes: download on top, upload below. The fill shows the utilisation (green < 60 %, yellow < 85 %, red above), the moving dots the direction of the data. Above and below: rate, bandwidth, utilisation and the peak minute.
- **Destination networks** (right), grouped by network operator (AS) and country, with the rates.

Clicking a node or the line opens the details on the right: where a device sends its data, which devices use a network, the hops to the internet. Without a selection the panel lists the **bottlenecks** found:

- line saturated (on average ≥ 70/85 % or peak minutes above 90 %), with the largest consumer
- latency rising under load (**bufferbloat**): latency in busy minutes against quiet ones
- slow router (> 20 ms, typically Wi-Fi or an overloaded router), delay at the provider (> 50 ms on top of the router), delay further out in the internet, packet loss
- devices with a poor connection (only those that answer ping at all), slow DNS servers (> 150 ms)
- the Pi itself: packet loss of Suricata or high CPU load

Below the graph: throughput over time with the bandwidth as a line, and latency over time.

**Settings** (on the tab, admins only): download and upload in Mbit/s from a speed test (`wan_down_mbit`, `wan_up_mbit`). Without them there is no utilisation. The active latency measurement (`netperf_ping`) is **off by default**. When switched on, the Pi pings the router, the provider's first router and the internet targets (`netperf_ping_targets`, default `1.1.1.1` and `9.9.9.9`) every 10 s, and the active local IPv4 devices every 30 s (`netperf_ping_devices`). It uses unprivileged ICMP sockets, which `net.ipv4.ping_group_range` allows on Raspberry Pi OS and Debian (set by systemd). Without them it times TCP connection set-ups instead; the provider's router and the devices are then not measured.

**How the numbers come about:**

- Bytes per device and destination come from the `flow` events. Suricata writes a flow only when it ends (when it is closed, or after a timeout without packets, for TCP 10 minutes by default), so the bytes are spread over the minutes the connection lasted, and a running download shows up when it ends. The total from the sensor (`decoder.bytes` from the `stats` events) includes running connections. The difference is added to the utilisation as an estimate (marked „≈“), split like the traffic of the last hour.
- DNS latency is the time between query and answer in the `dns` events, per DNS server. If the devices ask the router or a Pi-hole, this is the time including its upstream lookups.
- IPv6: global addresses of local devices are recognised by the router's MAC address (needs `ethernet: yes` in `suricata.yaml`) and counted for the IPv4 address with the same MAC.
- Data is kept for at most 7 days (`net_flows`), ping and DNS times for `retention_days`.

## Notifications

Settings → „Benachrichtigungen“ (or `notify_url` in `config.json`). Every message is a plain text HTTP POST with ntfy headers (title, priority, tags), so it works with the [ntfy app](https://ntfy.sh) and any webhook that accepts plain text. For ntfy.sh, make up a long secret topic, enter `https://ntfy.sh/<topic>` and subscribe to the same topic in the app. The topic name acts like a password. A self-hosted ntfy server works the same way.

- **Alerts** („Alerts sofort melden“): new alerts are reported within a minute after they are read, if the peer is on a block list (`alert_notify: "malicious"`, default) or on a block list or rated suspicious (`"suspicious"`). Signatures marked as harmless (including in context) are never reported. The same signature between the same IPs is reported at most every 6 hours. Alerts that existed before notifications were switched on are not reported afterwards.
- **Anomalies** from the chosen severity (see [Anomaly detection](#anomaly-detection)).
- **Weekly report** (`report_weekly: true`): on Mondays from 8:00 a summary of the last 7 days, the same as the „Bericht“ tab. „Bericht jetzt senden“ sends it right away.

„Testnachricht senden“ checks the URL. An existing `anomaly_notify_url` is used as long as no `notify_url` is set.

## Certificates, files and sensor

These views need a few settings in the `eve-log` of `/etc/suricata/suricata.yaml`. Suricata has to be restarted afterwards.

```yaml
outputs:
  - eve-log:
      types:
        - tls:
            extended: yes        # fingerprint, subject, issuerdn, notbefore, notafter
        - files:
            force-hash: [md5, sha256] # file hashes for MalwareBazaar
        - stats:
            totals: yes
            threads: no
            deltas: no
```

- **Certificates:** with `extended: yes` every TLS event contains the SHA1 fingerprint and the validity of the server certificate (TLS 1.3 encrypts the certificate, so Suricata only sees certificates of TLS 1.2 and older connections; many malware servers and IoT devices still use them). Self-signed certificates are normal for routers, NAS and cameras in the LAN; only certificates of servers on the internet are rated.
- **Files:** Suricata only sees files in unencrypted protocols. MalwareBazaar contains the hashes of the last 48 hours, so it catches current waves, not old malware. The events appear as `event_type: fileinfo`.
- **Sensor:** `stats` events appear every 8 seconds by default (`stats.interval`). The dashboard stores one snapshot per minute. Packet loss is `capture.kernel_drops` relative to `capture.kernel_packets`; in IPS mode with NFQUEUE the kernel does not count drops, so only processed packets are shown. Typical causes of loss on a Raspberry Pi: too little CPU, too small ring buffers (`af-packet` → `ring-size`) or too many rules.

## TLS fingerprints (JA3 / JA4)

JA3 and JA4 describe *how* a program negotiates a TLS connection (version, ciphers, extensions). They stay the same regardless of which IP or domain the program talks to. This makes malware clients stand out even if their server is on no block list, as well as unexpected programs (e.g. a Python script on a device that otherwise only uses a browser).

**Requirement:** Suricata must compute the fingerprints and write them to the eve log. The dashboard reads `ja3`/`ja3s` (object with `hash`) and `ja4`/`ja4s` (string) from `tls` and `quic` events, e.g. with:

```yaml
app-layer:
  protocols:
    tls:
      ja3-fingerprints: yes
      ja4-fingerprints: yes      # Suricata 7.0.4+ or 8
outputs:
  - eve-log:
      types:
        - tls:
            extended: yes
            custom: [subject, issuer, sni, version, ja3, ja3s, ja4]
```

The exact keys depend on the Suricata version (see the Suricata docs on "Eve JSON Output").

**„Fingerprints“ tab:** all fingerprints in the time range with rating, known application, devices, destinations (SNI) and number of connections. Fingerprints seen for the first time get a **NEU** badge. Admins can name a fingerprint (e.g. "Home Assistant") and mark it as harmless. The number on the tab counts suspicious or malicious fingerprints of the last 24 h that are not marked harmless. Also:

- The **alert details** show the fingerprints of the connection with their rating.
- **Reputation lookup** (Threat-Feeds tab) also accepts a JA3/JA4 hash and shows which devices used it, when and where to.

**Public lists** (Threat-Feeds tab, updated weekly):

| Feed | Content | Rating |
|---|---|---|
| [abuse.ch SSLBL JA3](https://sslbl.abuse.ch/blacklist/) | about 100 JA3 hashes of malware (Dridex, TrickBot, Tofsee …). **Not extended since 2021.** | hit = **suspicious**, because JA3 is not unique |
| [FoxIO JA4+ mapping](https://github.com/FoxIO-LLC/ja4) | official, license-free mapping by the JA4 authors: browsers, libraries, devices, but also Cobalt Strike, IcedID, Sliver | malware = **malicious**, browsers etc. = **known** |

How the dashboard rates:
- If a malware fingerprint shares its hash with normal software, it only counts as **suspicious**. Example: the JA4 of the Sliver agent is identical to that of every Go program.
- Server fingerprints (JA3S/JA4S) on their own are at most **suspicious**.

**Limits:** public lists of malicious fingerprints are small; the large JA4 database ja4db.com is no longer available. The bigger value is often noticing *new* or *unknown* fingerprints on your own network (filters "new" / "unknown"). A hit is a hint, not proof.

**Own lists** can be added via `custom_feeds` with `"kind": "ja3"` or `"kind": "ja4"`: one hash per line, optionally CSV with the label in the last column (the format of the abuse.ch list). JA4S hashes are detected automatically.

## Backup, restore and update

**What is backed up:** everything you entered yourself:
- paths, alert source, HTTPS and rules settings
- device names (by MAC or IP)
- signatures marked as harmless, including the context rules
- notes on TLS fingerprints
- muted anomaly warnings
- enabled and disabled threat feeds
- blocking rules created in the dashboard (from your rules file)
- optionally the users with password hash

Connections, alerts, host names and the IP-to-MAC mapping are learned again from eve.json. A MAC device name therefore reappears as soon as the device shows up on the network.

**Not included in the JSON export** are the learned profiles of the anomaly detection: hourly values, known ports, countries and domains, learning status and past warnings. They only live in `data/suricata.db`. If they are lost, the learning phase starts over (7 days). The full database backup covers them (see below).

**In the browser** (Einstellungen → „Sichern & Wiederherstellen“):
- **Export** downloads a JSON file.
- **Import** shows what the file contains before applying it. You choose the sections and whether the data is *merged* or *replaced*.
- **Automatic backups:** after every change the dashboard writes a backup to `data/backups/`. The newest 20 are kept. These JSON files do not depend on the database and survive a broken or incompletely copied `suricata.db`.
- **Notice on data loss:** if the dashboard starts with a database without own data while a backup contains some, it does not write an empty backup. Instead it shows the notice „Eigene Daten fehlen?“ (own data missing?) at the top with a button to restore.

**On the command line:**

```bash
sudo ./userdata.sh export ~/dashboard-backup.json      # --no-users to leave out users
sudo ./userdata.sh import ~/dashboard-backup.json      # --mode replace, --only devices,settings,rules
sudo ./userdata.sh list                                # automatic backups
```

Restart the service after an import on the command line.

**Full database backup** (including the anomaly profiles, connections and alerts):

```bash
sudo ./userdata.sh db-backup ~/dashboard-db-$(date +%F).db.gz    # works while the service is running
sudo systemctl stop suricata-dashboard
sudo ./userdata.sh db-restore ~/dashboard-db-2026-11-24.db.gz    # only with the service stopped
sudo systemctl start suricata-dashboard
```

- `db-backup` uses SQLite's backup API. The copy is therefore complete and consistent even while the service is running, including entries still in `suricata.db-wal`. With a `.gz` file name the copy is compressed. Afterwards the copy is checked for corruption.
- `db-restore` checks the file first and refuses to run while the service is active. The previous database is kept as `data/suricata.db.vor-restore-<timestamp>`; delete it once everything works.
- `settings.json`, feeds and the TLS certificate are not in the database. They are covered by the JSON export and the automatic backups, or are recreated.

### Updating the program

Everything you set in the browser lives in the `data/` folder (since version 1.8). Paths and the HTTPS setting are stored in `data/settings.json`, not in `config.json`. The safe way to update:

```bash
sudo ./userdata.sh db-backup ~/dashboard-db-$(date +%F).db.gz   # backup incl. anomaly profiles
sudo ./userdata.sh export ~/dashboard-backup.json      # additional backup of your own input (optional)
sudo systemctl stop suricata-dashboard          # important: stop before copying
# copy the new program files; do NOT overwrite data/ (and your own config.json), e.g.:
sudo rsync -a --exclude data --exclude config.json /tmp/suricata-dashboard/ /opt/suricata-dashboard/
sudo systemctl start suricata-dashboard
```

Why stopping matters: the database runs in WAL mode. New entries first go to `suricata.db-wal` and only later into `suricata.db`. Since 1.8 the dashboard moves everything into `suricata.db` when it shuts down. Copying the database while it is running, or copying only `suricata.db` without the `-wal` file, can lose the latest changes.

The learned anomaly profiles are preserved because they live in `data/suricata.db` and `data/` is not touched. Detection simply continues after the start. The `db-backup` file is only meant for emergencies, e.g. if `data/` was overwritten by accident while copying.

The shipped configuration is called `config.example.json`, so copying the program folder never overwrites your `config.json`. On the first start of 1.8 the dashboard moves paths previously changed in the browser from `config.json` to `data/settings.json` automatically.

## Configuration (`config.json`, optional)

`config.json` is optional. Without it the defaults apply. Copy `config.example.json` to `config.json` as a template. Values from `data/settings.json` (saved in the browser) take precedence over `config.json`.

| Key | Default | Meaning |
|---|---|---|
| `listen_port` | `8080` | Port of the web server |
| `eve_json` / `fast_log` | `/var/log/suricata/...` | Paths to the log files |
| `alert_source` | `fastlog` | `fastlog` reads alerts from fast.log, `eve` from eve.json (`event_type: alert`, also provides the app protocol) |
| `retention_days` | `30` | Older data is deleted hourly |
| `start_at_end` | `false` | `true` skips existing log data on the very first start |
| `new_signature_hours` | `24` | Time span in which a signature counts as "new" |
| `poll_interval_seconds` | `5` | Read interval |
| `threat_intel` | `true` | Download threat feeds automatically. With `false`, feeds already stored are still used, and "refresh" in the Threat-Feeds tab still works. |
| `tranco_top` | `100000` | How many top domains to load from the Tranco list |
| `trusted_domains` | `{}` | Your own trusted domains, e.g. `{"my-company.com": "Company VPN"}` (subdomains included) |
| `auth` | `true` | Login required. `false` = everyone on the network has full access |
| `https` | `false` | Enable HTTPS (also possible in the settings) |
| `https_port` | `8443` | HTTPS port |
| `http_redirect` | `true` | With HTTPS active, `listen_port` redirects to HTTPS |
| `https_cert` / `https_key` | `data/tls/cert.pem` / `key.pem` | Certificate and private key (PEM) |
| `https_self_signed` | `true` | Generate missing files as a self-signed certificate |
| `reverse_dns` | `true` | Look up names of local devices via reverse DNS |
| `anomaly_detection` | `true` | Behaviour profiles and anomaly warnings |
| `anomaly_learning_days` | `7` | Learning phase per device in days (at least 3 active days) |
| `notify_url` | `""` | Target for notifications via HTTP POST (e.g. `https://ntfy.sh/<secret-topic>`), also in the settings. Falls back to `anomaly_notify_url` |
| `alert_notify` | `malicious` | Report new alerts: `off`, `malicious` (block list hit) or `suspicious` (also suspicious peers) |
| `anomaly_notify_min_severity` | `medium` | Minimum severity of anomalies to send: `low`, `medium` or `high` |
| `report_weekly` | `false` | Send a weekly report on Mondays from 8:00 |
| `abusech_auth_key` | `""` | Free abuse.ch Auth-Key for URLhaus and MalwareBazaar (also in the Threat-Feeds tab) |
| `rules_dir` | `/var/lib/suricata/rules` | Directory with the official/external rules (also in the settings) |
| `local_rules` | `/etc/suricata/rules/local.rules` | Your own rules file the dashboard writes to (also in the settings) |
| `suricata_yaml` | `/etc/suricata/suricata.yaml` | Read to check `rule-files` (also in the settings) |
| `rules_reload` | `suricatasc` | `suricatasc`, `usr2` or `none` (also in the settings) |
| `osquery` | `false` | Accept osquery agents (also in the Agents tab) |
| `osquery_port` | `8444` | HTTPS port for the osquery endpoints |
| `osquery_retention_days` | `7` | How long agent connections are kept |
| `wan_down_mbit` | `0` | Download bandwidth of the internet connection in Mbit/s (from a speed test; 0 = unknown, also on the Netzperformance tab) |
| `wan_up_mbit` | `0` | Upload bandwidth in Mbit/s |
| `netperf_ping` | `false` | Measure latency actively (ping to router, provider, internet targets and devices) |
| `netperf_ping_targets` | `["1.1.1.1", "9.9.9.9"]` | Up to 5 public IPv4 addresses pinged as internet targets |
| `netperf_ping_devices` | `true` | With `netperf_ping`: also ping the active local devices |
| `custom_feeds` | `[]` | Your own lists, e.g. `[{"id": "mine", "name": "My list", "url": "https://…/ips.txt", "kind": "ip", "category": "malicious", "interval_h": 12}]`. `kind` is `ip` (IP/CIDR per line), `domain`, `ja3` or `ja4` (hash per line, optionally `,label`), `cert` (SHA1 per line) or `hash` (SHA256/MD5 per line); `category` is `malicious` or `suspicious`. |

The database is `data/suricata.db`. It also contains your harmless marks, device names and users. For backups, the export (see above) is better suited than a copy of the database.

### So that all charts are filled

In `/etc/suricata/suricata.yaml` these types should be enabled in the `eve-log` (the default in most installations): `flow`, `dns`, `tls`, `http`, `dhcp` for device names (and `ethernet: yes` for MAC addresses), and `alert` for `alert_source: eve`. For certificates, files and the sensor view see [Certificates, files and sensor](#certificates-files-and-sensor). With `alert_source: fastlog`, `fast` (fast.log) must be enabled as well.

## Notes

- **eve.json context:** while reading, the program remembers the byte offset in eve.json for every minute (a few KB in the database). For the details only the matching slice is read, at most 64 MB. After log rotation it searches `eve.json.1`, `eve.json-<date>` etc. in the same folder. Logs that are already **compressed** (`.gz`) or deleted cannot be searched. The retention in logrotate therefore decides how far back the context goes.
- **Copying:** over `http://` browsers block the modern clipboard API. There is a fallback, and if that is blocked too, a window with the selected text opens for copying with Ctrl+C. With HTTPS copying works directly.
- Even with login and HTTPS: do not expose the port to the internet. A VPN (e.g. WireGuard) is the better choice for remote access.
- Log rotation (move or copytruncate) is detected. The read position is stored in the database, so nothing is counted twice after a restart.
- With very large logs the program reads at most 32 MB per cycle and catches up step by step. The progress is shown in the Status tab.
- **Threat feeds:**
  - The Pi downloads about 25 MB on first start, then every 6 h to 7 days depending on the feed. For single-URL feeds it first asks whether anything changed (ETag/Last-Modified) and otherwise downloads nothing.
  - All feeds together need about 80 MB of RAM. The largest is the HaGeZi list with about 25 MB; it can be disabled in the Threat-Feeds tab.
  - If a download fails or returns unusable data, the old data stays active. The next attempt follows after 30 minutes.
  - Licences: Spamhaus DROP may only be used non-commercially or at small scale. For the other feeds the terms on the linked pages apply.
- **Live view:**
  - While it is open, the Pi reads eve.json every second instead of every `poll_interval_seconds` and writes to the database more often. 20 seconds after closing it or switching tabs it returns to the normal interval. In tests, connection tracking cost about 2 µs per event; the browser does the drawing.
  - At most 40 peers per device and 400 connections in total are shown. Connections with alerts are always shown.
  - Suricata writes `flow` events only at the end of a flow. Connections without a detected application protocol (no DNS/TLS/HTTP event) therefore only appear once they have ended. Very long connections can disappear in between until another event arrives. A longer hold time helps.
  - Device names only exist if Suricata sees DHCP (`dhcp` in the eve log) and a device requests its address again. They are stored in the database.
- **Device names:**
  - MAC addresses are only visible in the same network segment as the sensor. If a router sits between sensor and devices, all packets carry the router's MAC. The dashboard detects this when at least 4 IPv4 addresses share one MAC ("shared MAC") and then assigns names per IP.
  - Phones and laptops often use a "private" Wi-Fi MAC (badge "private MAC"). It usually stays the same per network. If it is set to "rotating", it changes and the name has to be set again.
  - Names refer to the current mapping: an old alert shows the name of the device that has the IP now.
- **Limits of the rating:** host names are assigned to an IP from all observed DNS answers. For CDN addresses (Akamai, Cloudflare …) serving many domains, an IP can therefore carry both "Windows Update" and a listed domain. The block list always wins. "Known service" does not mean "guaranteed harmless"; a look at the details is still worthwhile.

## Layout

```
backend/server.py           reader, SQLite, API, web server
backend/threatintel.py      download/store threat feeds, rate reputation
backend/live.py             active connections for the live view
backend/auth.py             users, login, sessions (also a command line tool)
backend/tls.py              HTTPS, self-signed certificate, redirect
backend/userdata.py         export/import and automatic backup of user data, database backup
backend/anomaly.py          behaviour profiles of local devices and anomaly detection
backend/enrich.py           heuristics: DGA names, beaconing, certificate checks, Suricata stats
backend/notify.py           notifications (ntfy/webhook): alerts, weekly report
backend/ctxflags.py         harmless marks with context (signature only for certain peers)
backend/rdns.py             names of local devices via reverse DNS
backend/rules.py            own blocking rules: build, read/write local.rules, check suricata.yaml, reload
backend/search.py           general search over the database and targeted reading of eve.json
backend/netperf.py          network performance: traffic per device/network, DNS latency, optional ping
backend/osq.py              osquery TLS endpoints (enroll, config, log), agent data, matching with alerts
frontend/index.html         entry point
frontend/login.html         login page
frontend/app.js             React app (German source texts)
frontend/i18n-en.js         English translations, keyed by the German text
frontend/style.css          styles (light/dark)
frontend/vendor/            React 18.3.1, htm 3.1.1, Chart.js 4.4.1
config.example.json         template for config.json (optional)
data/                       database, settings.json, backups (data/backups/), feeds (data/feeds/), certificate (data/tls/), enroll secret (data/osquery/)
start.sh                    start script
users.sh                    manage users on the command line
userdata.sh                 export/import user data, database backup/restore
suricata-dashboard.service  systemd unit
```

### Translations

German is the source language of the UI. `frontend/i18n-en.js` maps German texts to English:

- Static text in `html` templates, the props `title`, `placeholder` and `aria-label`, and string props of components are translated automatically when they match a key exactly (whitespace is collapsed).
- Texts composed with values use `T("… {n} …", { n })` in `app.js` and the same key with placeholders in `i18n-en.js`.
- Messages from the backend that contain values (e.g. `ungültige Domain: x`) are matched by `I18N_EN_PATTERNS` (regular expressions).
- In English mode, `window.__i18nMissing` in the browser console lists German texts that had no translation.

### API

All calls except `POST /api/login` need the session cookie (otherwise `401`). Modifying calls (`POST`/`DELETE`) and the settings/user/rules queries are restricted to administrators (otherwise `403`).

`POST /api/login {"username":"admin","password":"…","remember":true}` · `POST /api/logout` · `GET /api/me` · `POST /api/me/password {"old":"…","new":"…"}`
`GET /api/users` · `POST /api/users {"op":"add|role|password|delete|logout","username":"…","password":"…","role":"admin|viewer","must_change":true}`
`GET /api/rules` · `GET /api/rules/suggest?alert_id=<id>` or `?gid=1&sid=<sid>` · `POST /api/rules/build` (preview, writes nothing) and `POST /api/rules/add {"kind":"sig|ip|domain","action":"drop|reject","sid":2013028,"ip":"…","domain":"…","note":"…","reload":true}` · `POST /api/rules/modify {"sid":1000002,"op":"enable|disable|delete"}` · `POST /api/rules/reload` · `POST /api/rules/settings {"rules_dir":"…","local_rules":"…","suricata_yaml":"…","rules_reload":"suricatasc|usr2|none"}`
`GET /api/anomalies?status=open|all&days=30` · `GET /api/anomalies/device?dev=<MAC|IP>` · `POST /api/anomalies/ack {"ids":[1,2]}` or `{"all":true}` · `POST /api/anomalies/mute {"dev":"…","kind":"new|volume|time|dga|beacon|intel","metric":"domain","mute":true}` · `POST /api/anomalies/check`
`GET /api/userdata/export?users=0|1` · `POST /api/userdata/import {"data":{…export…},"sections":["device_names","settings"],"mode":"merge|replace"}` · `GET /api/userdata/backups` · `GET /api/userdata/backup?name=…` · `POST /api/userdata/backup_now`
`GET /api/fingerprints?hours=24` · `POST /api/fingerprints/note {"type":"ja4","fp":"t13d…","label":"Home Assistant","harmless":true}` · `GET /api/intel/lookup?q=<IP|domain|JA3|JA4|cert SHA1|file SHA256|MAC>`
`GET /api/sensor?hours=24` · `GET /api/certs?hours=24` · `GET /api/files?hours=24&limit=100&offset=0` · `GET /api/beacons?hours=24` · `GET /api/report?days=7`
`GET /api/notify` · `POST /api/notify {"notify_url":"…","alert_notify":"off|malicious|suspicious","anomaly_notify_min_severity":"medium","report_weekly":true}` · `POST /api/notify/test {"notify_url":"…"}` · `POST /api/notify/report {"days":7}` · `POST /api/intel/authkey {"key":"…"}` (empty key removes it)
`GET /api/search?q=<IP|domain|MAC|port|SID|hash|text>` · `GET /api/search/eve?q=…`
`GET /api/netperf?window=300|900|3600|21600|86400` · `POST /api/netperf/settings {"wan_down_mbit":3.8,"wan_up_mbit":2.5,"netperf_ping":false,"netperf_ping_targets":["1.1.1.1"],"netperf_ping_devices":true}`
`GET /api/https` · `POST /api/https {"enabled":true,"https_port":8443,"http_redirect":true,"regenerate":false}` (restarts the service)
`GET /api/agents` · `GET /api/agents/conns?node=<id>&hours=1` · `GET /api/agents/setup?host=<address>` (secret, certificate, flags) · `POST /api/agents {"enabled":true,"port":8444,"retention_days":7}` (restarts the service when enabled/port change) · `POST /api/agents/secret {"regenerate":true}` · `POST /api/agents/delete {"node":<id>}`

`GET /api/summary|traffic|protocols|top|alerts|alerts/timeline|signatures|flags|status|event_types?hours=24`
`GET /api/alert_context?id=<alert-id>&before=60&after=300` · `GET /api/settings` · `GET /api/settings/check?path=…` · `GET /api/settings/find` · `POST /api/settings {"eve_json":"…","fast_log":"…","alert_source":"fastlog"}`
`GET /api/live?hold=30&alerts=0&lan=1&groups=1` (enables the one-second interval for 20 s) · `GET /api/devices` · `GET /api/devices/names` · `POST /api/devices {"kind":"mac","key":"3c:22:fb:12:34:56","name":"Printer"}` (empty name deletes) · `POST /api/flags {"gid":1,"sid":2013504,"note":"apt"}` · `DELETE /api/flags?gid=1&sid=2013504`
`POST /api/flags {"gid":1,"sid":2014819,"kind":"service|asn|domain|cidr","value":"Windows Update","note":"…"}` (harmless in context) · `POST /api/flags/preview` (same body, saves nothing) · `GET /api/flags/rules` · `GET /api/flags/suggest?alert_id=<id>` or `?gid=1&sid=<sid>` · `DELETE /api/flags?rule=<id>`

## License

MIT, see [LICENSE](LICENSE). The bundled libraries in `frontend/vendor/` keep their own licenses, see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
