"""
Suricata Dashboard - Benachrichtigungen (nur Python-Standardbibliothek)

* send():      Text per HTTP-POST an notify_url (z. B. https://ntfy.sh/<geheimes-thema> oder ein
               eigener Webhook, der Klartext annimmt). Titel/Prioritaet/Tags als ntfy-Header.
* Notifier:    Hintergrund-Thread
    - neue Alerts mit Blocklisten-Treffer sofort melden (alert_notify: off | malicious | suspicious)
    - Wochenbericht montags ab 8 Uhr (report_weekly: true)
"""

import json
import logging
import threading
import time
import urllib.request

log = logging.getLogger("suricata-dashboard")

ALERT_MODES = ("off", "malicious", "suspicious")
DEDUP_SECONDS = 6 * 3600        # gleiche Signatur + gleiche IPs nur einmal in 6 Std melden
REPORT_WEEKDAY = 0              # Montag
REPORT_HOUR = 8


def url(cfg):
    """Ziel-URL: notify_url, aus Kompatibilitaet sonst anomaly_notify_url."""
    return (cfg.get("notify_url") or cfg.get("anomaly_notify_url") or "").strip()


def send(cfg, title, body, priority="default", tags="", target=None):
    """Rueckgabe: None bei Erfolg, sonst Fehlertext."""
    target = target or url(cfg)
    if not target:
        return "keine Benachrichtigungs-URL eingestellt"
    headers = {"Title": _header(title), "Priority": priority, "Content-Type": "text/plain; charset=utf-8",
               "User-Agent": "suricata-dashboard"}
    if tags:
        headers["Tags"] = tags
    req = urllib.request.Request(target, data=body.encode("utf-8"), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15):
            pass
        return None
    except Exception as e:
        log.warning("Benachrichtigung fehlgeschlagen: %s", e)
        return str(e)


def _header(text):
    """Header ohne Sonderzeichen direkt, sonst RFC 2047 (UTF-8), das versteht z. B. ntfy."""
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        import base64
        return "=?UTF-8?B?%s?=" % base64.b64encode(text.encode("utf-8")).decode("ascii")


class Notifier(threading.Thread):
    INTERVAL = 60

    def __init__(self, cfg, connect, api):
        super().__init__(daemon=True, name="notifier")
        self.cfg, self.connect, self.api = cfg, connect, api
        self.recent = {}     # (sid, src, dest) -> Zeitpunkt der letzten Meldung
        self.last_error = None
        self.last_sent = None

    def run(self):
        time.sleep(20)
        while True:
            for fn in (self.check_alerts, self.check_report):
                try:
                    fn()
                except Exception as e:
                    self.last_error = str(e)
                    log.exception("Benachrichtigung: %s", fn.__name__)
            time.sleep(self.INTERVAL)

    # ---- Zustand --------------------------------------------------------------

    def _state(self, conn, key, default=None):
        row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        try:
            return json.loads(row["value"]) if row else default
        except ValueError:
            return default

    @staticmethod
    def _set_state(conn, key, value):
        with conn:
            conn.execute("INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET "
                         "value=excluded.value", (key, json.dumps(value)))

    # ---- Alerts ---------------------------------------------------------------

    def check_alerts(self):
        mode = self.cfg.get("alert_notify", "malicious")
        conn = self.connect(self.cfg["db_path"])
        try:
            max_id = conn.execute("SELECT COALESCE(MAX(id), 0) m FROM alerts").fetchone()["m"]
            last = self._state(conn, "notify:alert_id")
            if last is None or last > max_id or mode not in ALERT_MODES[1:] or not url(self.cfg):
                # erster Lauf, Datenbank neu oder abgeschaltet: nur merken, nichts nachmelden
                self._set_state(conn, "notify:alert_id", max_id)
                return
            if max_id == last:
                return
            rows = [dict(r) for r in conn.execute(
                "SELECT a.* FROM alerts a WHERE a.id > ? AND a.id <= ? AND a.ctx_flag IS NULL AND NOT EXISTS "
                "(SELECT 1 FROM flags f WHERE f.gid=a.gid AND f.sid=a.sid) ORDER BY a.id LIMIT 2000",
                (last, max_id))]
            reps = self.api.assess_ips(conn, {r["src_ip"] for r in rows} | {r["dest_ip"] for r in rows}, keep_names=2)
        finally:
            conn.close()
        wanted = ("malicious",) if mode == "malicious" else ("malicious", "suspicious")
        now = time.time()
        self.recent = {k: t for k, t in self.recent.items() if now - t < DEDUP_SECONDS}
        hits = []
        for r in rows:
            sr, dr = reps.get(r["src_ip"]), reps.get(r["dest_ip"])
            verdict = self.api.intel.combine([sr, dr])
            if verdict not in wanted:
                continue
            key = (r["gid"], r["sid"], r["src_ip"], r["dest_ip"])
            if key in self.recent:
                continue
            self.recent[key] = now
            hits.append((r, verdict, sr, dr))
        conn = self.connect(self.cfg["db_path"])
        try:
            self._set_state(conn, "notify:alert_id", max_id)
        finally:
            conn.close()
        if hits:
            self.send_alerts(hits)

    def _who(self, ip, rep, names):
        if not ip:
            return "–"
        dev = names.get(ip)
        if dev:
            return "%s (%s)" % (dev[0], ip)
        if rep and rep.get("names"):
            return "%s (%s)" % (rep["names"][0]["name"], ip)
        return ip

    def send_alerts(self, hits):
        names = self.api.device_names({})
        lines = []
        for r, verdict, sr, dr in hits[:15]:
            bad = [x for x in (sr, dr) if x and x.get("verdict") in ("malicious", "suspicious")]
            why = ", ".join(sorted({l["name"] for x in bad for l in x.get("lists") or []} |
                                   {l["name"] for x in bad for n in x.get("names") or [] for l in n.get("lists") or []}))
            lines.append("%s %s\n  %s → %s%s%s" % (
                "⚠" if verdict == "malicious" else "!", r["signature"],
                self._who(r["src_ip"], sr, names), self._who(r["dest_ip"], dr, names),
                ":%s" % r["dest_port"] if r["dest_port"] is not None else "",
                "\n  " + why if why else ""))
        if len(hits) > 15:
            lines.append("… und %d weitere" % (len(hits) - 15))
        worst = "malicious" if any(h[1] == "malicious" for h in hits) else "suspicious"
        title = "Suricata: %d Alert(s) mit %s" % (len(hits), "Blocklisten-Treffer" if worst == "malicious"
                                                    else "auffälliger Gegenstelle")
        err = send(self.cfg, title, "\n".join(lines), priority="high" if worst == "malicious" else "default",
                   tags="rotating_light" if worst == "malicious" else "warning")
        self.last_error = err
        if not err:
            self.last_sent = int(time.time())

    # ---- Wochenbericht ----------------------------------------------------------

    def check_report(self):
        if not self.cfg.get("report_weekly") or not url(self.cfg):
            return
        lt = time.localtime()
        if lt.tm_wday != REPORT_WEEKDAY or lt.tm_hour < REPORT_HOUR:
            return
        week = time.strftime("%G-W%V", lt)
        conn = self.connect(self.cfg["db_path"])
        try:
            if self._state(conn, "notify:report_week") == week:
                return
            self._set_state(conn, "notify:report_week", week)
        finally:
            conn.close()
        self.send_report()

    def send_report(self, days=7):
        rep = self.api.report({"days": [str(days)]})
        err = send(self.cfg, "Suricata: Wochenbericht" if days == 7 else "Suricata: Bericht (%d Tage)" % days,
                   report_text(rep), priority="low", tags="bar_chart")
        self.last_error = err
        return err


# ---------------------------------------------------------------------------
# Bericht als Text
# ---------------------------------------------------------------------------

def _bytes(v):
    v = float(v or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or u == "TB":
            return ("%.0f %s" if u == "B" or v >= 10 else "%.1f %s") % (v, u)
        v /= 1024.0


def _n(v):
    return "{:,}".format(int(v or 0)).replace(",", ".")


def report_text(r):
    """Kurzfassung des Berichts (Api.report) fuer die Benachrichtigung."""
    t = r["totals"]
    out = ["%s bis %s" % (time.strftime("%d.%m.", time.localtime(r["from"])),
                          time.strftime("%d.%m.%Y", time.localtime(r["to"]))),
           "Verbindungen: %s, Daten: %s" % (_n(t["flows"]), _bytes(t["bytes"])),
           "Alerts: %s offen, %s harmlos, %s blockiert" % (_n(t["alerts_open"]), _n(t["alerts_harmless"]),
                                                          _n(t["alerts_blocked"]))]
    if t.get("rep_bad"):
        out.append("⚠ %s offene Alerts mit Blocklisten-Treffer" % _n(t["rep_bad"]))
    if r.get("sensor") and r["sensor"].get("drop_pct") is not None and r["sensor"]["drop_pct"] >= 0.1:
        out.append("Sensor: %.2f %% Pakete verloren" % r["sensor"]["drop_pct"])
    def section(title, items, fmt, limit=8):
        if items:
            out.append("")
            out.append("%s (%d):" % (title, len(items)))
            out.extend("• " + fmt(x) for x in items[:limit])
            if len(items) > limit:
                out.append("• … +%d" % (len(items) - limit))
    section("Neue Geräte", r["new_devices"], lambda d: " ".join(filter(None, [
        d.get("name") or d.get("ip") or d.get("mac"), "(%s)" % d["vendor"] if d.get("vendor") else None])))
    section("Neue Signaturen", r["new_signatures"], lambda s: "%s (%s×)" % (s["signature"], _n(s["count"])))
    section("Anomalien", r["anomalies"], lambda a: "[%s] %s – %s" % (a["severity"], a.get("device") or a["dev"], a["title"]))
    section("DNS am lokalen Resolver vorbei", r["dns_bypass"], lambda x: "%s: %s" % (x.get("device") or x["dev"], x["item"]))
    section("Regelmäßige Verbindungen (Beaconing)", r["beacons"], lambda b: "%s → %s %s alle %ss" % (
        b.get("device") or b["dev"], b.get("name") or b["peer"], b["port"], int(b["interval"])), limit=5)
    section("Top-Geräte nach Datenvolumen", r["volume"], lambda v: "%s: %s ↑ / %s ↓" % (
        v.get("device") or v["dev"], _bytes(v["bytes_out"]), _bytes(v["bytes_in"])), limit=5)
    if r.get("feed_errors"):
        section("Feeds mit Fehler", r["feed_errors"], lambda f: "%s: %s" % (f["name"], f["error"]), limit=5)
    return "\n".join(out)
