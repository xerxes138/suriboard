"""
Suricata Dashboard - osquery-Agents

Das Dashboard spricht das TLS-Protokoll von osquery (config_plugin=tls, logger_plugin=tls):

* /osquery/enroll  Agent meldet sich mit dem Enroll-Secret an und bekommt einen Node-Key
* /osquery/config  liefert die geplanten Abfragen (offene Sockets mit Prozess, Programm-Hashes,
                   Netzwerkadressen, Systeminfo, lauschende Ports)
* /osquery/log     nimmt die Ergebnisse entgegen und speichert sie in SQLite

Die Endpunkte laufen auf einem eigenen HTTPS-Port, der nur diese drei Pfade kennt. Ad-hoc-Abfragen
(distributed) gibt es bewusst nicht: das Dashboard kann auf den Geraeten nichts ausloesen.

Die gespeicherten Verbindungen werden ueber IP:Port-Paare mit den Suricata-Alerts verknuepft, damit
zu einem Alert angezeigt werden kann, welches Programm die Verbindung aufgebaut hat.
"""

import contextlib
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler

log = logging.getLogger("suricata-dashboard")

SCHEMA = """
CREATE TABLE IF NOT EXISTS osq_nodes (
    id              INTEGER PRIMARY KEY,
    key_hash        TEXT UNIQUE,
    host_identifier TEXT UNIQUE,
    hostname        TEXT,
    os_name         TEXT,
    os_version      TEXT,
    platform        TEXT,
    hardware        TEXT,
    osquery_version TEXT,
    enrolled        INTEGER,
    last_seen       INTEGER,
    last_ip         TEXT,
    last_config     INTEGER,
    last_error      TEXT,
    last_error_at   INTEGER
);
-- Adressen der Netzwerkkarten eines Agents (verbindet den Agent mit dem Geraet im Dashboard)
CREATE TABLE IF NOT EXISTS osq_addrs (
    node_id   INTEGER NOT NULL,
    address   TEXT NOT NULL,
    mac       TEXT,
    interface TEXT,
    last_seen INTEGER,
    PRIMARY KEY (node_id, address)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_osq_addrs_addr ON osq_addrs(address);
-- Verbindungen mit Prozess (aus process_open_sockets)
CREATE TABLE IF NOT EXISTS osq_conns (
    node_id     INTEGER NOT NULL,
    proto       INTEGER NOT NULL,
    local_addr  TEXT NOT NULL,
    local_port  INTEGER NOT NULL,
    remote_addr TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    pid         INTEGER NOT NULL,
    process     TEXT,
    path        TEXT,
    cmdline     TEXT,
    first_seen  INTEGER,
    last_seen   INTEGER,
    PRIMARY KEY (node_id, proto, local_addr, local_port, remote_addr, remote_port, pid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_osq_conns_remote ON osq_conns(remote_addr, remote_port);
CREATE INDEX IF NOT EXISTS idx_osq_conns_seen ON osq_conns(node_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_osq_conns_local ON osq_conns(local_addr, last_seen);
-- SHA256 der laufenden Programme
CREATE TABLE IF NOT EXISTS osq_binaries (
    node_id   INTEGER NOT NULL,
    path      TEXT NOT NULL,
    sha256    TEXT,
    last_seen INTEGER,
    PRIMARY KEY (node_id, path)
) WITHOUT ROWID;
-- Lauschende Ports
CREATE TABLE IF NOT EXISTS osq_listen (
    node_id   INTEGER NOT NULL,
    proto     INTEGER NOT NULL,
    address   TEXT NOT NULL,
    port      INTEGER NOT NULL,
    process   TEXT,
    path      TEXT,
    last_seen INTEGER,
    PRIMARY KEY (node_id, proto, address, port)
) WITHOUT ROWID;
"""

ENDPOINTS = {"enroll": "/osquery/enroll", "config": "/osquery/config", "log": "/osquery/log"}

# Abfragen, die jeder Agent ausfuehrt. Alle als Snapshot: jedes Mal die komplette Tabelle,
# daraus ergibt sich "zuletzt gesehen". Bei 10 s Abstand gehen sehr kurze Verbindungen verloren.
SOCK_INTERVAL = 10
SCHEDULE = {
    "dash_sockets": {
        "query": "SELECT s.pid, s.protocol, s.local_address, s.local_port, s.remote_address, s.remote_port, "
                 "p.name, p.path, p.cmdline FROM process_open_sockets s LEFT JOIN processes p USING (pid) "
                 "WHERE s.remote_port != 0 AND s.remote_address NOT IN ('', '0.0.0.0', '::')",
        "interval": SOCK_INTERVAL, "snapshot": True,
    },
    "dash_binaries": {
        "query": "SELECT DISTINCT p.path, h.sha256 FROM processes p JOIN hash h ON h.path = p.path "
                 "WHERE p.path != ''",
        "interval": 120, "snapshot": True,
    },
    "dash_listening": {
        "query": "SELECT l.protocol, l.address, l.port, p.name, p.path FROM listening_ports l "
                 "LEFT JOIN processes p USING (pid) WHERE l.port != 0",
        "interval": 300, "snapshot": True,
    },
    "dash_interfaces": {
        "query": "SELECT a.interface, a.address, d.mac FROM interface_addresses a "
                 "LEFT JOIN interface_details d USING (interface)",
        "interval": 120, "snapshot": True,
    },
    "dash_system": {
        "query": "SELECT s.hostname, s.hardware_vendor, s.hardware_model, o.name AS os_name, "
                 "o.version AS os_version, o.platform FROM system_info s, os_version o",
        "interval": 3600, "snapshot": True,
    },
}

MAX_BODY = 16 * 1024 * 1024
MAX_ROWS = 20000           # pro Abfrage und Lieferung
ENROLL_FAIL_LIMIT = 10     # Fehlversuche pro IP ...
ENROLL_FAIL_WINDOW = 600   # ... in so vielen Sekunden
MATCH_SLACK = 2 * SOCK_INTERVAL + 30   # Sekunden Toleranz beim Abgleich mit Alerts
NEAR_WINDOW = 300          # "wahrscheinlich": gleiches Ziel innerhalb von +-5 Min


def norm_ip(s):
    """Einheitliche Schreibweise (Suricata und osquery schreiben IPv6 unterschiedlich)."""
    if not s:
        return ""
    try:
        ip = ipaddress.ip_address(str(s).split("%")[0])
    except ValueError:
        return str(s)
    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return ip.compressed


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def _clip(s, n):
    s = "" if s is None else str(s)
    return s[:n]


def is_loopback(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_loopback or a.is_unspecified
    except ValueError:
        return False


def migrate(conn):
    """Spalten, die nach Version 1.16.0 dazugekommen sind."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(osq_nodes)")}
    if "last_error_at" not in cols:
        conn.execute("ALTER TABLE osq_nodes ADD COLUMN last_error_at INTEGER")
        conn.commit()


class Osquery:
    def __init__(self, cfg, connect):
        self.cfg = cfg
        self.connect = connect
        self.dir = os.path.join(os.path.dirname(cfg["db_path"]), "osquery")
        self.secret_path = os.path.join(self.dir, "enroll_secret")
        self._fails = {}
        self._lock = threading.Lock()
        self.stats = {"logs": 0, "rows": 0, "last_log": None}

    def init_db(self):
        conn = self.connect(self.cfg["db_path"])
        try:
            conn.executescript(SCHEMA)
            migrate(conn)
        finally:
            conn.close()

    # ---- Enroll-Secret -----------------------------------------------------------

    def secret(self, regenerate=False):
        if not regenerate:
            try:
                with open(self.secret_path) as f:
                    s = f.read().strip()
                if s:
                    return s
            except FileNotFoundError:
                pass
        os.makedirs(self.dir, exist_ok=True)
        s = secrets.token_urlsafe(24)
        old = os.umask(0o077)
        try:
            tmp = self.secret_path + ".tmp"
            with open(tmp, "w") as f:
                f.write(s + "\n")
            os.replace(tmp, self.secret_path)
        finally:
            os.umask(old)
        return s

    # ---- Protokoll -----------------------------------------------------------------

    def handle(self, path, body, client_ip):
        """Antwort (dict) auf eine Anfrage eines Agents."""
        if path == ENDPOINTS["enroll"]:
            return self.enroll(body, client_ip)
        node = self._node(body.get("node_key"))
        if not node:
            return {"node_invalid": True}
        if path == ENDPOINTS["config"]:
            return self.config(node, client_ip)
        if path == ENDPOINTS["log"]:
            return self.ingest(node, body, client_ip)
        raise KeyError(path)

    def _too_many_fails(self, ip):
        now = time.time()
        with self._lock:
            lst = [t for t in self._fails.get(ip, []) if now - t < ENROLL_FAIL_WINDOW]
            self._fails[ip] = lst
            if len(self._fails) > 1000:
                self._fails = {k: v for k, v in self._fails.items() if v}
            return len(lst) >= ENROLL_FAIL_LIMIT

    def _fail(self, ip):
        with self._lock:
            self._fails.setdefault(ip, []).append(time.time())

    def enroll(self, body, client_ip):
        if self._too_many_fails(client_ip):
            log.warning("osquery: zu viele Enroll-Fehlversuche von %s", client_ip)
            return {"node_invalid": True}
        given = str(body.get("enroll_secret") or "").strip()
        if not given or not hmac.compare_digest(given.encode(), self.secret().encode()):
            self._fail(client_ip)
            log.warning("osquery: Enroll von %s mit falschem Secret abgelehnt", client_ip)
            return {"node_invalid": True}
        hid = _clip(body.get("host_identifier") or client_ip, 200)
        det = body.get("host_details") or {}
        si, ov, oi = det.get("system_info") or {}, det.get("os_version") or {}, det.get("osquery_info") or {}
        key = secrets.token_urlsafe(32)
        now = int(time.time())
        hw = " ".join(x for x in (si.get("hardware_vendor"), si.get("hardware_model")) if x)
        with self._db() as c:
            c.execute(
                "INSERT INTO osq_nodes (key_hash, host_identifier, hostname, os_name, os_version, platform, "
                "hardware, osquery_version, enrolled, last_seen, last_ip) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(host_identifier) DO UPDATE SET key_hash=excluded.key_hash, "
                "hostname=excluded.hostname, os_name=excluded.os_name, os_version=excluded.os_version, "
                "platform=excluded.platform, hardware=excluded.hardware, osquery_version=excluded.osquery_version, "
                "enrolled=excluded.enrolled, last_seen=excluded.last_seen, last_ip=excluded.last_ip",
                (_hash_key(key), hid, _clip(si.get("hostname") or si.get("computer_name"), 200),
                 _clip(ov.get("name"), 100), _clip(ov.get("version"), 100), _clip(ov.get("platform"), 50),
                 _clip(hw, 200), _clip(oi.get("version"), 50), now, now, client_ip))
        log.info("osquery: Agent %s (%s) von %s angemeldet", si.get("hostname") or hid, ov.get("name") or "?", client_ip)
        return {"node_key": key, "node_invalid": False}

    def _node(self, key):
        if not key or not isinstance(key, str):
            return None
        with self._db() as c:
            r = c.execute("SELECT id, hostname FROM osq_nodes WHERE key_hash=?", (_hash_key(key),)).fetchone()
        return dict(r) if r else None

    def config(self, node, client_ip):
        now = int(time.time())
        with self._db() as c:
            c.execute("UPDATE osq_nodes SET last_config=?, last_seen=?, last_ip=? WHERE id=?",
                      (now, now, client_ip, node["id"]))
        return {"schedule": SCHEDULE, "node_invalid": False}

    def ingest(self, node, body, client_ip):
        now = int(time.time())
        data = body.get("data") or []
        if not isinstance(data, list):
            data = []
        kind = body.get("log_type")
        nid = node["id"]
        n_rows = 0
        with self._db() as c:
            c.execute("UPDATE osq_nodes SET last_seen=?, last_ip=? WHERE id=?", (now, client_ip, nid))
            if kind == "status":
                errs = [d for d in data if isinstance(d, dict) and _int(d.get("severity")) >= 2]
                if errs:
                    c.execute("UPDATE osq_nodes SET last_error=?, last_error_at=? WHERE id=?",
                              (_clip(errs[-1].get("message"), 500), now, nid))
                return {}
            if kind != "result":
                return {}
            for item in data:
                if isinstance(item, str):
                    try:
                        item = json.loads(item)
                    except ValueError:
                        continue
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                ts = _int(item.get("unixTime"), now)
                # gepufferte Daten (Agent war offline) behalten ihre Zeit; Unsinn und Zukunft -> jetzt
                if ts > now + 600 or ts < now - 7 * 86400:
                    ts = now
                rows = item.get("snapshot")
                if rows is None:          # differentielle Ergebnisse (falls jemand das umstellt)
                    cols = item.get("columns")
                    if item.get("action") == "removed" or not isinstance(cols, dict):
                        continue
                    rows = [cols]
                if not isinstance(rows, list):
                    continue
                rows = [r for r in rows[:MAX_ROWS] if isinstance(r, dict)]
                n_rows += len(rows)
                fn = self.HANDLERS.get(name)
                if fn:
                    fn(self, c, nid, ts, rows)
        with self._lock:
            self.stats["logs"] += 1
            self.stats["rows"] += n_rows
            self.stats["last_log"] = now
        return {}

    # ---- Ergebnisse speichern ---------------------------------------------------------

    def _sockets(self, c, nid, ts, rows):
        vals = []
        for r in rows:
            la, ra = norm_ip(r.get("local_address")), norm_ip(r.get("remote_address"))
            if not ra or is_loopback(ra):
                continue
            vals.append((nid, _int(r.get("protocol")), la, _int(r.get("local_port")), ra,
                         _int(r.get("remote_port")), _int(r.get("pid")), _clip(r.get("name"), 200),
                         _clip(r.get("path"), 500), _clip(r.get("cmdline"), 1000), ts, ts))
        c.executemany(
            "INSERT INTO osq_conns VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(node_id, proto, local_addr, local_port, remote_addr, remote_port, pid) DO UPDATE SET "
            "last_seen=MAX(last_seen, excluded.last_seen), process=excluded.process, path=excluded.path, "
            "cmdline=excluded.cmdline", vals)

    def _binaries(self, c, nid, ts, rows):
        c.executemany(
            "INSERT INTO osq_binaries VALUES (?,?,?,?) ON CONFLICT(node_id, path) DO UPDATE SET sha256=excluded.sha256, "
            "last_seen=excluded.last_seen",
            [(nid, _clip(r.get("path"), 500), _clip(r.get("sha256"), 64).lower(), ts)
             for r in rows if r.get("path") and r.get("sha256")])

    def _listening(self, c, nid, ts, rows):
        c.execute("DELETE FROM osq_listen WHERE node_id=?", (nid,))
        c.executemany(
            "INSERT OR REPLACE INTO osq_listen VALUES (?,?,?,?,?,?,?)",
            [(nid, _int(r.get("protocol")), norm_ip(r.get("address")), _int(r.get("port")),
              _clip(r.get("name"), 200), _clip(r.get("path"), 500), ts) for r in rows])

    def _interfaces(self, c, nid, ts, rows):
        c.execute("DELETE FROM osq_addrs WHERE node_id=?", (nid,))
        vals = []
        for r in rows:
            a = norm_ip(r.get("address"))
            if not a or is_loopback(a):
                continue
            try:
                if ipaddress.ip_address(a).is_link_local:
                    continue
            except ValueError:
                continue
            vals.append((nid, a, _clip(r.get("mac"), 17).lower() or None, _clip(r.get("interface"), 100), ts))
        c.executemany("INSERT OR REPLACE INTO osq_addrs VALUES (?,?,?,?,?)", vals)

    def _system(self, c, nid, ts, rows):
        if not rows:
            return
        r = rows[0]
        hw = " ".join(x for x in (r.get("hardware_vendor"), r.get("hardware_model")) if x)
        c.execute("UPDATE osq_nodes SET hostname=COALESCE(NULLIF(?, ''), hostname), os_name=?, os_version=?, "
                  "platform=?, hardware=? WHERE id=?",
                  (_clip(r.get("hostname"), 200), _clip(r.get("os_name"), 100), _clip(r.get("os_version"), 100),
                   _clip(r.get("platform"), 50), _clip(hw, 200), nid))

    HANDLERS = {
        "dash_sockets": _sockets, "dash_binaries": _binaries, "dash_listening": _listening,
        "dash_interfaces": _interfaces, "dash_system": _system,
    }

    # ---- Abfragen fuers Dashboard ---------------------------------------------------------

    @contextlib.contextmanager
    def _db(self):
        conn = self.connect(self.cfg["db_path"])
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def nodes(self, c, since):
        out = []
        for r in c.execute("SELECT * FROM osq_nodes ORDER BY hostname COLLATE NOCASE, id"):
            d = dict(r)
            d.pop("key_hash", None)
            d["addrs"] = [dict(a) for a in c.execute(
                "SELECT address, mac, interface FROM osq_addrs WHERE node_id=? ORDER BY address", (d["id"],))]
            n = c.execute("SELECT COUNT(*) n, COUNT(DISTINCT path) p FROM osq_conns WHERE node_id=? AND last_seen>=?",
                          (d["id"], since)).fetchone()
            d["conns"], d["processes"] = n["n"], n["p"]
            out.append(d)
        return out

    def node_conns(self, c, node_id, since, limit=500):
        # gleiche Programm/Ziel-Kombination (andere lokale Ports, neue PIDs) zu einer Zeile zusammenfassen
        rows = [dict(r) for r in c.execute(
            "SELECT k.proto, k.remote_addr, k.remote_port, MAX(k.pid) pid, k.process, k.path, MAX(k.cmdline) cmdline, "
            "MIN(k.first_seen) first_seen, MAX(k.last_seen) last_seen, COUNT(*) n, b.sha256 FROM osq_conns k "
            "LEFT JOIN osq_binaries b ON b.node_id=k.node_id AND b.path=k.path "
            "WHERE k.node_id=? AND k.last_seen>=? "
            "GROUP BY k.proto, k.remote_addr, k.remote_port, k.process, k.path "
            "ORDER BY last_seen DESC LIMIT ?", (node_id, since, limit))]
        listen = [dict(r) for r in c.execute(
            "SELECT proto, address, port, process, path FROM osq_listen WHERE node_id=? ORDER BY port", (node_id,))]
        return rows, listen

    def node_for_ip(self, c, ip, ts=None):
        """Agent, dessen Geraet die IP hat: laut Netzwerkkarten, ersatzweise laut eigenen Verbindungen."""
        ip = norm_ip(ip)
        r = c.execute("SELECT n.id, n.hostname, n.last_seen FROM osq_addrs a JOIN osq_nodes n ON n.id=a.node_id "
                      "WHERE a.address=? ORDER BY n.last_seen DESC LIMIT 1", (ip,)).fetchone()
        if not r:
            since = (ts or int(time.time())) - 86400
            r = c.execute("SELECT n.id, n.hostname, n.last_seen FROM osq_conns k JOIN osq_nodes n ON n.id=k.node_id "
                          "WHERE k.local_addr=? AND k.last_seen>=? ORDER BY k.last_seen DESC LIMIT 1",
                          (ip, since)).fetchone()
        return dict(r) if r else None

    def match_alert(self, c, a):
        """Welcher Prozess auf welchem Agent gehoert zur Verbindung eines Alerts?

        exact: gleiche IPs und Ports, zeitlich passend. near: gleiches Ziel vom selben Geraet
        kurz vor oder nach dem Alert (die Verbindung selbst war zu kurz fuer die 10-s-Abfrage)."""
        src, dst = norm_ip(a.get("src_ip")), norm_ip(a.get("dest_ip"))
        sp, dp, ts = a.get("src_port"), a.get("dest_port"), a["ts"]
        out = {"matches": [], "agents": [], "interval": SOCK_INTERVAL}
        for ip in (src, dst):
            node = self.node_for_ip(c, ip, ts) if ip else None
            if node:
                out["agents"].append(dict(node, ip=ip))
        if not out["agents"]:
            return out
        cols = ("SELECT n.hostname, k.node_id, k.proto, k.local_addr, k.local_port, k.remote_addr, k.remote_port, "
                "k.pid, k.process, k.path, k.cmdline, k.first_seen, k.last_seen, b.sha256 FROM osq_conns k "
                "JOIN osq_nodes n ON n.id=k.node_id "
                "LEFT JOIN osq_binaries b ON b.node_id=k.node_id AND b.path=k.path ")
        seen = set()

        def add(rows, how):
            for r in rows:
                key = (r["node_id"], r["pid"], r["path"], r["remote_addr"], r["remote_port"])
                if key in seen:
                    continue
                seen.add(key)
                out["matches"].append(dict(r, match=how))

        if sp is not None and dp is not None:
            for la, lp, ra, rp in ((src, sp, dst, dp), (dst, dp, src, sp)):
                add(c.execute(cols + "WHERE k.remote_addr=? AND k.remote_port=? AND k.local_port=? "
                              "AND k.local_addr IN (?, '0.0.0.0', '::') "
                              "AND k.first_seen<=? AND k.last_seen>=? LIMIT 10",
                              (ra, rp, lp, la, ts + MATCH_SLACK, ts - MATCH_SLACK)).fetchall(), "exact")
        if not out["matches"]:
            for ag in out["agents"]:
                peer = dst if ag["ip"] == src else src
                peer_port = dp if ag["ip"] == src else sp
                q = cols + ("WHERE k.node_id=? AND k.remote_addr=? AND k.first_seen<=? AND k.last_seen>=? ")
                args = [ag["id"], peer, ts + NEAR_WINDOW, ts - NEAR_WINDOW]
                if peer_port is not None:
                    q += "AND k.remote_port=? "
                    args.append(peer_port)
                add(c.execute(q + "ORDER BY ABS(k.last_seen-?) LIMIT 5", args + [ts]).fetchall(), "near")
        return out

    def delete_node(self, c, node_id):
        for t in ("osq_conns", "osq_binaries", "osq_listen", "osq_addrs"):
            c.execute("DELETE FROM %s WHERE node_id=?" % t, (node_id,))
        return c.execute("DELETE FROM osq_nodes WHERE id=?", (node_id,)).rowcount

    def cleanup(self, c, retention_days):
        cut = int(time.time()) - int(retention_days) * 86400
        c.execute("DELETE FROM osq_conns WHERE last_seen<?", (cut,))
        c.execute("DELETE FROM osq_binaries WHERE last_seen<?", (cut,))

    def start_maintenance(self):
        """Stuendlich alte Verbindungen loeschen."""
        def loop():
            while True:
                time.sleep(3600)
                try:
                    with self._db() as c:
                        self.cleanup(c, self.cfg.get("osquery_retention_days", 7))
                except Exception as e:
                    log.warning("osquery: Aufraeumen fehlgeschlagen: %s", e)
        threading.Thread(target=loop, name="osquery-cleanup", daemon=True).start()

    def flags_text(self, host, port, os_name):
        """Inhalt von osquery.flags fuer einen Agent."""
        if os_name == "windows":
            base = r"C:\Program Files\osquery"
            cert, secret = base + r"\dashboard.pem", base + r"\enroll_secret"
        else:
            base = "/var/osquery" if os_name == "macos" else "/etc/osquery"
            cert, secret = base + "/dashboard.pem", base + "/enroll_secret"
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        lines = [
            "--tls_hostname=%s:%d" % (host, port),
            "--tls_server_certs=" + cert,
            "--enroll_secret_path=" + secret,
            "--enroll_tls_endpoint=" + ENDPOINTS["enroll"],
            "--config_plugin=tls",
            "--config_tls_endpoint=" + ENDPOINTS["config"],
            "--config_refresh=300",
            "--logger_plugin=tls",
            "--logger_tls_endpoint=" + ENDPOINTS["log"],
            "--logger_tls_period=5",
            "--host_identifier=uuid",
            "--disable_distributed=true",
            # ereignisbasierte Tabellen werden nicht genutzt; spart u. a. den udev-Monitor
            "--disable_events=true",
        ]
        return "\n".join(lines) + "\n"


def make_handler(osq):
    """HTTP-Handler fuer den osquery-Port: kennt nur die drei osquery-Pfade."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "SuricataDashboard/1.0"

        def log_message(self, fmt, *args):
            log.debug("osquery %s - %s", self.address_string(), fmt % args)

        def _send(self, obj, code=200):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send({"error": "not found"}, 404)

        def do_POST(self):
            path = self.path.split("?", 1)[0].rstrip("/")
            if path not in ENDPOINTS.values():
                return self._send({"error": "not found"}, 404)
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
                if n > MAX_BODY:
                    return self._send({"error": "too large"}, 413)
                raw = self.rfile.read(n)
                if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
                        raw = g.read(MAX_BODY + 1)
                    if len(raw) > MAX_BODY:
                        return self._send({"error": "too large"}, 413)
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("JSON object expected")
                return self._send(osq.handle(path, body, self.client_address[0]))
            except (ValueError, OSError, EOFError) as e:
                return self._send({"error": "bad request: %s" % e}, 400)
            except Exception:
                log.exception("osquery: Fehler bei %s", path)
                return self._send({"error": "internal error"}, 500)

    return Handler
