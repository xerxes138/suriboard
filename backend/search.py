"""
General search over everything the dashboard has stored, plus a targeted look into eve.json.

search_db():  fast, database only. Recognises IP addresses, MAC addresses, domains, ports
              ('udp/19300', '19300'), SIDs, hashes/fingerprints and free text (signature,
              device or process names) and collects what each table knows about the term.
search_eve(): reads eve.json for the raw events. To stay quick on the Pi it does not read the
              whole file: the hours in which the term was seen (from the talkers, beacons and
              alerts tables) are looked up in the eve.json index and only those parts are read.
              Without known hours it reads the newest part of the current file.
"""

import json
import os
import re
import time
from collections import defaultdict

import anomaly
import threatintel
from live import addr_kind
from threatintel import looks_like_ip, norm_domain

LIMIT = 25
EVE_MAX_BYTES = 128 * 1024 * 1024     # read at most this much eve.json per search
EVE_TAIL_BYTES = 64 * 1024 * 1024     # without known hours: the newest part of the file
EVE_MAX_HOURS = 12
EVE_TIME_BUDGET = 10.0                # seconds
EVE_MAX_EVENTS = 300
CHUNK = 8 * 1024 * 1024
RAW_MAX = 20000                       # candidate lines; short numbers ('443') match a lot
RE_PORT = re.compile(r"^(?:(tcp|udp|sctp|icmp)\s*[/: ]\s*)?(\d{1,5})$", re.I)
RE_HEX = re.compile(r"^[0-9a-f]{32,64}$")

# Helpers from server.py, set by setup() (server imports this module, not the other way round)
H = {}


def setup(**helpers):
    H.update(helpers)


def classify(term):
    """(type, normalised value): ip, mac, port, sid, hash, fingerprint, domain or text."""
    t = term.strip()
    low = t.lower()
    if looks_like_ip(t):
        return "ip", t
    mac = H["norm_mac"](low)
    if mac:
        return "mac", mac
    m = RE_PORT.match(low)
    if m:
        port = int(m.group(2))
        if m.group(1):
            return "port", "%s/%d" % (m.group(1).upper(), port)
        return "number", str(port)
    if RE_HEX.match(low) or threatintel.norm_sha1(low) and ":" in low:
        return "hash", low
    if H["fp_type_for"](t)[1]:
        return "fingerprint", low
    d = norm_domain(t)
    if d and "." in d and " " not in t:
        return "domain", d
    return "text", t


def _rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql, args)]


def _like(s):
    return "%" + s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def search_db(api, term):
    term = (term or "").strip()
    if len(term) < 2:
        raise ValueError("Suchbegriff zu kurz")
    kind, v = classify(term)
    out = {"q": term, "type": kind, "value": v, "sections": {}}
    S = out["sections"]
    now = int(time.time())
    # Reputation / lookup (the same as on the Threat-Feeds tab)
    if kind in ("ip", "mac", "hash", "fingerprint", "domain"):
        try:
            out["lookup"] = api.intel_lookup({"q": [v]})
        except (ValueError, KeyError):
            pass
    with api.db() as c:
        ips = []
        if kind == "ip":
            ips = [v]
        elif kind == "domain":
            ips = [r["ip"] for r in c.execute(
                "SELECT ip, MAX(last_seen) l FROM ip_names WHERE name=? OR name LIKE ? GROUP BY ip "
                "ORDER BY l DESC LIMIT 20", (v, "%." + v))]
        elif kind == "mac":
            ips = [r["ip"] for r in c.execute("SELECT ip FROM hosts WHERE mac=? ORDER BY last_seen DESC", (v,))]

        # --- local device
        devs = set()
        if kind == "mac":
            devs.add(v)
        if kind == "ip" and addr_kind(v) == "device":
            devs.add(anomaly.dev_for_ip(c, v))
        if kind == "text":
            lk = _like(term)
            for r in c.execute("SELECT kind, key FROM device_names WHERE name LIKE ? ESCAPE '\\' LIMIT 20", (lk,)):
                devs.add(r["key"])
            for r in c.execute("SELECT mac FROM macs WHERE dhcp_name LIKE ? ESCAPE '\\' LIMIT 20", (lk,)):
                devs.add(r["mac"])
            try:
                for r in c.execute("SELECT ip FROM rdns WHERE name LIKE ? ESCAPE '\\' LIMIT 20", (lk,)):
                    devs.add(anomaly.dev_for_ip(c, r["ip"]))
            except Exception:
                pass
        devs.discard(None)

        # --- host names of the IP
        if kind == "ip":
            S["names"] = _rows(c, "SELECT name, source, first_seen, last_seen, count FROM ip_names WHERE ip=? "
                                  "ORDER BY last_seen DESC LIMIT ?", (v, LIMIT))
        elif kind == "domain":
            S["names"] = _rows(c, "SELECT ip, name, source, first_seen, last_seen, count FROM ip_names "
                                  "WHERE name=? OR name LIKE ? ORDER BY last_seen DESC LIMIT ?", (v, "%." + v, LIMIT))

        # --- traffic volume (talkers, per hour)
        keys = []
        if kind == "ip":
            keys = [("src_ip", v), ("dest_ip", v)]
        elif kind == "domain":
            keys = [(k, v) for k in ("dns", "tls_sni", "http_host")]
        elif kind == "port":
            keys = [("dest_port", v)]
        elif kind == "number":
            keys = [("dest_port", "%s/%s" % (p, v)) for p in ("TCP", "UDP")]
        traffic = []
        for k, key in keys:
            r = c.execute("SELECT COUNT(*) hours, SUM(count) n, SUM(bytes) b, MIN(hour) first, MAX(hour) last "
                          "FROM talkers WHERE kind=? AND key=?", (k, key)).fetchone()
            if r and r["n"]:
                days = _rows(c, "SELECT hour - hour % 86400 day, SUM(count) n, SUM(bytes) b FROM talkers "
                                "WHERE kind=? AND key=? AND hour >= ? GROUP BY day ORDER BY day", (k, key, now - 14 * 86400))
                traffic.append({"kind": k, "key": key, "count": r["n"], "bytes": r["b"], "hours": r["hours"],
                                "first": r["first"], "last": r["last"] + 3599, "days": days})
        if kind == "domain":
            # subdomains in DNS/SNI
            for r in c.execute("SELECT kind, key, SUM(count) n, MIN(hour) first, MAX(hour) last FROM talkers "
                               "WHERE kind IN ('dns','tls_sni','http_host') AND key LIKE ? GROUP BY kind, key "
                               "ORDER BY n DESC LIMIT 15", ("%." + v,)):
                traffic.append({"kind": r["kind"], "key": r["key"], "count": r["n"], "bytes": None,
                                "first": r["first"], "last": r["last"] + 3599, "days": []})
        if traffic:
            S["traffic"] = traffic

        # --- devices that used a domain / port (behaviour profiles)
        seen = []
        if kind == "domain":
            seen = _rows(c, "SELECT dev, kind, item, first_seen, last_seen, count FROM dev_seen "
                            "WHERE kind='domain' AND item=? ORDER BY last_seen DESC LIMIT ?",
                         (anomaly.base_domain(v) or v, LIMIT))
        elif kind in ("port", "number"):
            items = [v] if kind == "port" else ["TCP/" + v, "UDP/" + v]
            seen = _rows(c, "SELECT dev, kind, item, first_seen, last_seen, count FROM dev_seen WHERE kind IN "
                            "('port','lan_port','in_port') AND item IN (%s) ORDER BY last_seen DESC LIMIT ?"
                            % ",".join("?" * len(items)), items + [LIMIT])
        elif devs:
            seen = _rows(c, "SELECT dev, kind, item, first_seen, last_seen, count FROM dev_seen WHERE dev IN (%s) "
                            "AND kind IN ('domain','port','country','app') ORDER BY last_seen DESC LIMIT 60"
                            % ",".join("?" * len(devs)), list(devs))
        if seen:
            S["seen"] = seen

        # --- alerts
        if kind in ("ip", "domain", "mac") and ips:
            ph = ",".join("?" * len(ips))
            n = c.execute("SELECT COUNT(*) n, MIN(ts) first, MAX(ts) last FROM alerts WHERE src_ip IN (%s) "
                          "OR dest_ip IN (%s)" % (ph, ph), ips + ips).fetchone()
            S["alerts"] = {"count": n["n"], "first": n["first"], "last": n["last"],
                           "items": _rows(c, "SELECT * FROM alerts WHERE src_ip IN (%s) OR dest_ip IN (%s) "
                                             "ORDER BY ts DESC LIMIT ?" % (ph, ph), ips + ips + [LIMIT])}
        elif kind == "number":
            S["signatures"] = _rows(c, "SELECT s.*, f.status flag FROM signatures s LEFT JOIN flags f "
                                       "ON f.gid=s.gid AND f.sid=s.sid WHERE s.sid=?", (int(v),))
            n = c.execute("SELECT COUNT(*) n FROM alerts WHERE dest_port=? OR src_port=?", (int(v), int(v))).fetchone()
            if n["n"]:
                S["alerts"] = {"count": n["n"], "items": _rows(
                    c, "SELECT * FROM alerts WHERE dest_port=? OR src_port=? ORDER BY ts DESC LIMIT ?",
                    (int(v), int(v), LIMIT))}
        elif kind == "port":
            proto, _, port = v.partition("/")
            n = c.execute("SELECT COUNT(*) n FROM alerts WHERE proto=? AND (dest_port=? OR src_port=?)",
                          (proto, int(port), int(port))).fetchone()
            if n["n"]:
                S["alerts"] = {"count": n["n"], "items": _rows(
                    c, "SELECT * FROM alerts WHERE proto=? AND (dest_port=? OR src_port=?) ORDER BY ts DESC LIMIT ?",
                    (proto, int(port), int(port), LIMIT))}
        elif kind == "text":
            S["signatures"] = _rows(c, "SELECT s.*, f.status flag FROM signatures s LEFT JOIN flags f "
                                       "ON f.gid=s.gid AND f.sid=s.sid WHERE s.signature LIKE ? ESCAPE '\\' "
                                       "OR s.category LIKE ? ESCAPE '\\' ORDER BY s.last_seen DESC LIMIT ?",
                                    (_like(term), _like(term), LIMIT))

        # --- regular connections
        if kind in ("ip", "mac") or devs:
            conds, args = [], []
            if kind == "ip":
                conds += ["peer=?", "ip=?"]
                args += [v, v]
            if devs:
                conds.append("dev IN (%s)" % ",".join("?" * len(devs)))
                args += list(devs)
            b = _rows(c, "SELECT * FROM beacons WHERE %s ORDER BY last_seen DESC LIMIT ?" % " OR ".join(conds),
                      args + [LIMIT])
        elif kind == "domain":
            b = _rows(c, "SELECT * FROM beacons WHERE peer=? OR peer LIKE ? ORDER BY last_seen DESC LIMIT ?",
                      (v, "%." + v, LIMIT))
        elif kind in ("port", "number"):
            ports = [v] if kind == "port" else ["TCP/" + v, "UDP/" + v]
            b = _rows(c, "SELECT * FROM beacons WHERE port IN (%s) ORDER BY last_seen DESC LIMIT ?"
                      % ",".join("?" * len(ports)), ports + [LIMIT])
        else:
            b = []
        if b:
            S["beacons"] = b

        # --- anomalies
        conds, args = [], []
        if kind == "ip":
            conds += ["ip=?", "item=?", "item LIKE ? ESCAPE '\\'", "detail LIKE ? ESCAPE '\\'"]
            args += [v, v, _like(v + " "), _like('"%s"' % v)]
        if kind == "domain":
            conds += ["item=?", "item LIKE ?", "detail LIKE ? ESCAPE '\\'"]
            args += [v, "%." + v, _like(v)]
        if kind in ("port", "number"):
            conds += ["item LIKE ? ESCAPE '\\'"]
            args += [_like(v)]
        if kind == "text":
            conds += ["title LIKE ? ESCAPE '\\'", "item LIKE ? ESCAPE '\\'"]
            args += [_like(term), _like(term)]
        if devs:
            conds.append("dev IN (%s)" % ",".join("?" * len(devs)))
            args += list(devs)
        if conds:
            a = _rows(c, "SELECT id, ts, dev, ip, kind, metric, item, severity, title, status FROM anomalies "
                         "WHERE %s ORDER BY ts DESC LIMIT ?" % " OR ".join(conds), args + [LIMIT])
            if a:
                S["anomalies"] = a

        # --- TLS certificates, files, fingerprints
        if kind == "ip":
            certs = _rows(c, "SELECT fp, subject, issuer, sni, server, client, not_after, first_seen, last_seen, count "
                             "FROM tls_certs WHERE server=? OR client=? ORDER BY last_seen DESC LIMIT ?", (v, v, LIMIT))
            files = _rows(c, "SELECT * FROM files WHERE peer=? OR local_ip=? ORDER BY last_seen DESC LIMIT ?", (v, v, LIMIT))
            fps = _rows(c, "SELECT type, fp, ip, first_seen, last_seen, count FROM fp_clients WHERE ip=? "
                           "ORDER BY last_seen DESC LIMIT ?", (v, LIMIT))
            fps += _rows(c, "SELECT type, fp, server, first_seen, last_seen, count FROM fp_servers WHERE server=? "
                            "ORDER BY last_seen DESC LIMIT ?", (v, LIMIT))
        elif kind == "domain":
            certs = _rows(c, "SELECT fp, subject, issuer, sni, server, client, not_after, first_seen, last_seen, count "
                             "FROM tls_certs WHERE sni=? OR sni LIKE ? OR subject LIKE ? ESCAPE '\\' "
                             "ORDER BY last_seen DESC LIMIT ?", (v, "%." + v, _like(v), LIMIT))
            files = _rows(c, "SELECT * FROM files WHERE host=? OR host LIKE ? ORDER BY last_seen DESC LIMIT ?",
                          (v, "%." + v, LIMIT))
            fps = _rows(c, "SELECT type, fp, server, first_seen, last_seen, count FROM fp_servers WHERE server=? "
                           "OR server LIKE ? ORDER BY last_seen DESC LIMIT ?", (v, "%." + v, LIMIT))
        elif kind == "text":
            certs = _rows(c, "SELECT fp, subject, issuer, sni, server, client, not_after, first_seen, last_seen, count "
                             "FROM tls_certs WHERE subject LIKE ? ESCAPE '\\' OR issuer LIKE ? ESCAPE '\\' "
                             "ORDER BY last_seen DESC LIMIT ?", (_like(term), _like(term), LIMIT))
            files = _rows(c, "SELECT * FROM files WHERE filename LIKE ? ESCAPE '\\' OR magic LIKE ? ESCAPE '\\' "
                             "ORDER BY last_seen DESC LIMIT ?", (_like(term), _like(term), LIMIT))
            fps = []
        elif kind == "hash":
            certs = _rows(c, "SELECT fp, subject, issuer, sni, server, client, not_after, first_seen, last_seen, count "
                             "FROM tls_certs WHERE fp=?", (threatintel.norm_sha1(v) or v,))
            files = _rows(c, "SELECT * FROM files WHERE hash=? OR md5=? OR sha1=? ORDER BY last_seen DESC LIMIT ?",
                          (v, v, v, LIMIT))
            fps = _rows(c, "SELECT type, fp, ip, first_seen, last_seen, count FROM fp_clients WHERE fp=? "
                           "ORDER BY last_seen DESC LIMIT ?", (v, LIMIT))
        else:
            certs, files, fps = [], [], []
        if certs:
            S["certs"] = certs
        if files:
            S["files"] = files
        if fps:
            S["fingerprints"] = fps

        # --- osquery agents: which program
        try:
            if kind == "ip":
                agents = _rows(c, "SELECT n.hostname, c.process, c.path, c.cmdline, c.local_addr, c.remote_addr, "
                                  "c.remote_port, c.proto, c.first_seen, c.last_seen FROM osq_conns c JOIN osq_nodes n "
                                  "ON n.id=c.node_id WHERE c.remote_addr=? OR c.local_addr=? "
                                  "ORDER BY c.last_seen DESC LIMIT ?", (v, v, LIMIT))
            elif kind in ("port", "number"):
                port = int(v.partition("/")[2] or v)
                agents = _rows(c, "SELECT n.hostname, c.process, c.path, c.cmdline, c.local_addr, c.remote_addr, "
                                  "c.remote_port, c.proto, c.first_seen, c.last_seen FROM osq_conns c JOIN osq_nodes n "
                                  "ON n.id=c.node_id WHERE c.remote_port=? ORDER BY c.last_seen DESC LIMIT ?",
                               (port, LIMIT))
            elif kind == "text":
                agents = _rows(c, "SELECT n.hostname, c.process, c.path, c.cmdline, c.local_addr, c.remote_addr, "
                                  "c.remote_port, c.proto, c.first_seen, c.last_seen FROM osq_conns c JOIN osq_nodes n "
                                  "ON n.id=c.node_id WHERE c.process LIKE ? ESCAPE '\\' OR c.path LIKE ? ESCAPE '\\' "
                                  "ORDER BY c.last_seen DESC LIMIT ?", (_like(term), _like(term), LIMIT))
            else:
                agents = []
        except Exception:
            agents = []
        if agents:
            S["agents"] = agents

    # labels for every device key that appears
    keys = set(devs)
    for sec in ("seen", "beacons", "anomalies"):
        for r in S.get(sec, []):
            keys.add(r["dev"])
    labels = api._dev_labels(keys) if keys else {}
    for sec in ("seen", "beacons", "anomalies"):
        for r in S.get(sec, []):
            r["device"] = labels.get(r["dev"])
    if devs:
        S["devices"] = [labels[d] for d in devs if d in labels]
    if S.get("beacons"):
        with api.db() as c:
            reps = api.assess_ips(c, {r["peer"] for r in S["beacons"]}, keep_names=3)
        for r in S["beacons"]:
            r["rep"] = H["compact_rep"](reps.get(r["peer"]))
    out["eve"] = kind != "text" or len(term) >= 4
    return out


# ---------------------------------------------------------------------------
# eve.json
# ---------------------------------------------------------------------------

def _needles(kind, v, term):
    if kind == "ip":
        return [('"%s"' % v).encode()]
    if kind == "mac":
        return [v.encode()]
    if kind == "domain":
        return [v.encode()]
    if kind in ("port", "number"):
        # coarse pre-filter on the bytes; the parsed events are checked exactly afterwards
        return [v.partition("/")[2].encode() if kind == "port" else v.encode()]
    return [term.encode()]


def _hours(c, kind, v):
    """Hours (newest first) in which the term was seen, from the aggregate tables."""
    hours = set()
    if kind == "ip":
        keys = [("src_ip", v), ("dest_ip", v)]
    elif kind == "domain":
        keys = [(k, v) for k in ("dns", "tls_sni", "http_host")]
    elif kind == "port":
        keys = [("dest_port", v)]
    elif kind == "number":
        keys = [("dest_port", "TCP/" + v), ("dest_port", "UDP/" + v)]
    else:
        keys = []
    for k, key in keys:
        for r in c.execute("SELECT hour FROM talkers WHERE kind=? AND key=? ORDER BY hour DESC LIMIT ?",
                           (k, key, EVE_MAX_HOURS)):
            hours.add(r["hour"])
    if kind == "ip":
        for r in c.execute("SELECT ts FROM alerts WHERE src_ip=? OR dest_ip=? ORDER BY ts DESC LIMIT 50", (v, v)):
            hours.add(r["ts"] - r["ts"] % 3600)
        for r in c.execute("SELECT last_seen FROM beacons WHERE peer=? OR ip=?", (v, v)):
            hours.add(r["last_seen"] - r["last_seen"] % 3600)
    elif kind == "domain":
        for r in c.execute("SELECT MAX(last_seen) l FROM ip_names WHERE name=?", (v,)):
            if r["l"]:
                hours.add(r["l"] - r["l"] % 3600)
    return sorted(hours, reverse=True)[:EVE_MAX_HOURS]


def _merge(ranges):
    """[(inode, start, end|None)] -> merged per inode."""
    by = defaultdict(list)
    for ino, s, e in ranges:
        by[ino].append((s, e))
    out = []
    for ino, lst in by.items():
        lst.sort(key=lambda x: x[0])
        cur = None
        for s, e in lst:
            if cur and (cur[1] is None or s <= cur[1]):
                if cur[1] is not None:
                    cur[1] = None if e is None else max(cur[1], e)
            else:
                if cur:
                    out.append((ino, cur[0], cur[1]))
                cur = [s, e]
        if cur:
            out.append((ino, cur[0], cur[1]))
    return out


def _scan(path, start, end, needles, budget, deadline, hits):
    """Matching lines of path[start:end]; returns bytes read."""
    read = 0
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        end = size if end is None else min(end, size)
        f.seek(start)
        rest = b""
        pos = start
        while pos < end and read < budget and time.time() < deadline and len(hits) < RAW_MAX:
            data = f.read(min(CHUNK, end - pos))
            if not data:
                break
            pos += len(data)
            read += len(data)
            data = rest + data
            cut = data.rfind(b"\n")
            if cut < 0:
                rest = data
                continue
            rest = data[cut + 1:]
            block = data[:cut]
            if not any(nd in block for nd in needles):
                continue
            for raw in block.split(b"\n"):
                if any(nd in raw for nd in needles):
                    hits.append(raw)
        if rest and any(nd in rest for nd in needles):
            hits.append(rest)
    return read


def search_eve(api, term):
    parse_eve_ts = H["parse_eve_ts"]
    kind, v = classify(term)
    if kind == "text" and len(term.strip()) < 4:
        raise ValueError("Für die Suche in eve.json mindestens 4 Zeichen")
    needles = _needles(kind, v, term.strip())
    notes, files = [], []
    with api.db() as c:
        hours = _hours(c, kind, v)
        ranges = []
        for h in hours:
            ranges += api._ranges(c, h, h + 3600)
    ranges = _merge(ranges)
    deadline = time.time() + EVE_TIME_BUDGET
    hits, total = [], 0
    if not ranges:
        path = api.cfg["eve_json"]
        try:
            size = os.path.getsize(path)
            start = max(0, size - EVE_TAIL_BYTES)
            if start:
                with open(path, "rb") as f:     # start at a line boundary
                    f.seek(start)
                    start += len(f.readline())
            total += _scan(path, start, None, needles, EVE_TAIL_BYTES, deadline, hits)
            files.append({"path": path, "bytes": total})
            notes.append("tail")
        except OSError as e:
            notes.append("error:%s" % e)
    else:
        # newest ranges first
        ranges.sort(key=lambda r: (r[2] is None, r[1]), reverse=True)
        for ino, start, end in ranges:
            if total >= EVE_MAX_BYTES or time.time() >= deadline:
                notes.append("budget")
                break
            path = api._eve_file_for_inode(ino)
            if not path:
                notes.append("rotated")
                continue
            try:
                n = _scan(path, start, end, needles, EVE_MAX_BYTES - total, deadline, hits)
            except OSError as e:
                notes.append("error:%s" % e)
                continue
            total += n
            files.append({"path": path, "bytes": n})
    if time.time() >= deadline:
        notes.append("time")
    if len(hits) >= RAW_MAX:
        notes.append("budget")

    events = []
    for raw in hits:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if kind in ("port", "number"):
            proto, _, port = v.partition("/") if kind == "port" else ("", "", v)
            port = int(port)
            hit = port in (ev.get("src_port"), ev.get("dest_port")) or (
                kind == "number" and (ev.get("alert") or {}).get("signature_id") == port)
            if not hit or (proto and (ev.get("proto") or "").upper() != proto):
                continue
        ev["_ts"] = parse_eve_ts(ev.get("timestamp"))
        events.append(ev)
    events.sort(key=lambda e: e["_ts"], reverse=True)
    found = len(events)

    # summary: connections (flows) and the local devices involved
    conns = {}
    types = defaultdict(int)
    devices = set()
    for ev in events:
        types[ev.get("event_type") or "?"] += 1
        for ip in (ev.get("src_ip"), ev.get("dest_ip")):
            if ip and addr_kind(ip) == "device":
                devices.add(ip)
        if ev.get("event_type") != "flow":
            continue
        f = ev.get("flow") or {}
        key = (ev.get("src_ip"), ev.get("dest_ip"), ev.get("proto"), ev.get("dest_port"), ev.get("app_proto"))
        x = conns.get(key)
        if x is None:
            x = conns[key] = {"src_ip": key[0], "dest_ip": key[1], "proto": key[2], "dest_port": key[3],
                              "app_proto": key[4], "flows": 0, "bytes_out": 0, "bytes_in": 0,
                              "first": ev["_ts"], "last": ev["_ts"], "src_ports": set()}
        x["flows"] += 1
        x["bytes_out"] += int(f.get("bytes_toserver") or 0)
        x["bytes_in"] += int(f.get("bytes_toclient") or 0)
        x["first"] = min(x["first"], ev["_ts"])
        x["last"] = max(x["last"], ev["_ts"])
        if len(x["src_ports"]) < 50 and ev.get("src_port") is not None:
            x["src_ports"].add(ev["src_port"])
    conn_list = sorted(conns.values(), key=lambda x: -x["flows"])[:30]
    for x in conn_list:
        x["src_ports"] = len(x["src_ports"])
    dm = api.device_map()
    return {
        "q": term, "type": kind, "hours": hours, "files": files, "bytes_read": total, "notes": notes,
        "found": found, "types": dict(types), "connections": conn_list,
        "devices": [{"ip": ip, "name": (dm.get(ip) or {}).get("name"), "mac": (dm.get(ip) or {}).get("mac")}
                    for ip in sorted(devices)],
        "events": events[:EVE_MAX_EVENTS],
    }
