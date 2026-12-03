"""
Reverse DNS for local devices.

A background thread asks the system resolver for the names of the local addresses in the
hosts table and stores them in the rdns table. The names are only a fallback: own names and
the DHCP host name take precedence (see Api.device_map).
"""

import ipaddress
import logging
import re
import socket
import threading
import time

log = logging.getLogger("suricata-dashboard")

SCHEMA = """
-- Reverse-DNS-Namen lokaler Adressen (name NULL = kein Eintrag)
CREATE TABLE IF NOT EXISTS rdns (
    ip      TEXT PRIMARY KEY,
    name    TEXT,
    checked INTEGER NOT NULL
) WITHOUT ROWID;
"""

INTERVAL = 60            # look for new addresses this often
RECHECK = 3600           # ask again after this time if the address is still active
MAX_FAILURES = 3         # resolver unreachable: give up until the next round
TRY_AGAIN = 2            # h_errno: temporary failure


def short_name(fqdn, ip):
    """'printer.fritz.box' -> 'printer'; None for names that say nothing about the device."""
    label = (fqdn or "").strip().rstrip(".").split(".")[0][:64]
    if label == "_gateway":          # systemd's nss-myhostname for the default router
        return "gateway"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", label) or label.isdigit() or label == "localhost":
        return None
    # generated names such as PC-192-168-178-20 or the address itself
    if ":" not in ip and re.search(r"(?<!\d)%s(?!\d)" % ip.replace(".", "[-_]"), label):
        return None
    return label


def lookup(ip):
    """Short name or None if there is no entry. Raises OSError on temporary failures."""
    try:
        return short_name(socket.gethostbyaddr(ip)[0], ip)
    except socket.herror as e:
        if e.errno == TRY_AGAIN:
            raise
        return None
    except UnicodeError:
        return None


class Resolver(threading.Thread):
    def __init__(self, cfg, connect):
        super().__init__(daemon=True, name="rdns")
        self.conn = connect(cfg["db_path"])

    def run(self):
        while True:
            try:
                self.check()
            except Exception as e:
                log.warning("Reverse DNS fehlgeschlagen: %s", e)
            time.sleep(INTERVAL)

    def check(self):
        rows = self.conn.execute(
            "SELECT h.ip, r.name FROM hosts h LEFT JOIN rdns r ON r.ip = h.ip "
            "WHERE r.ip IS NULL OR (r.checked < ? AND h.last_seen > r.checked) "
            "ORDER BY h.last_seen DESC", (int(time.time()) - RECHECK,)).fetchall()
        failures = 0
        for r in rows:
            ip, name = r["ip"], r["name"]
            if not ipaddress.ip_address(ip).is_link_local:   # never in DNS
                try:
                    name = lookup(ip)
                    failures = 0
                except OSError as e:   # keep the previous name
                    log.debug("Reverse DNS %s: %s", ip, e)
                    failures += 1
            with self.conn as c:
                c.execute("INSERT INTO rdns(ip, name, checked) VALUES(?,?,?) "
                          "ON CONFLICT(ip) DO UPDATE SET name=excluded.name, checked=excluded.checked",
                          (ip, name, int(time.time())))
            if failures >= MAX_FAILURES:
                return
