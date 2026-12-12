"""
Network performance: how much data flows where, with what latency, and where the bottlenecks are.

Sources (all passive unless the optional ping is switched on):

* flow events:  bytes per local device and destination network (ASN), split into upload and
                download. Suricata writes a flow only when it ends, so the bytes are spread
                evenly over the minutes the flow lasted.
* stats events: decoder.bytes is the exact total the sensor saw (table sensor_stats). The part
                that is not in any finished flow yet belongs to connections that are still
                running; it is used to estimate the current utilisation.
* dns events:   time between query and answer, per DNS server.
* Prober:       optional (netperf_ping, default off). Pings the router, the first hop at the
                provider, a few internet targets and the active local devices, every 10 s.
                Uses unprivileged ICMP sockets (net.ipv4.ping_group_range, set by systemd on
                Debian and Raspberry Pi OS); without them it falls back to timing TCP connects.

IPv6: global addresses of local devices look like internet addresses. A flow between two global
addresses counts when one side sent or received it via the router's MAC address (learned from
IPv4 traffic to the internet, needs `ethernet: yes` in suricata.yaml). Its traffic is added to the
IPv4 address the device uses with the same MAC.
"""

import ipaddress
import logging
import os
import select
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

from live import addr_kind

log = logging.getLogger("suricata-dashboard")

SCHEMA = """
-- Bytes je Minute, lokalem Geraet (IP) und Ziel: 'AS<nr>', 'ext' (ohne ASN-Daten),
-- 'lan:<ip>' (anderes lokales Geraet) oder 'mcast'. up/down aus Sicht des Geraets.
CREATE TABLE IF NOT EXISTS net_flows (
    minute INTEGER NOT NULL,
    device TEXT NOT NULL,
    peer   TEXT NOT NULL,
    up     INTEGER DEFAULT 0,
    down   INTEGER DEFAULT 0,
    flows  INTEGER DEFAULT 0,
    PRIMARY KEY (minute, device, peer)
) WITHOUT ROWID;

-- DNS-Antwortzeiten je Minute und DNS-Server
CREATE TABLE IF NOT EXISTS net_dns (
    minute INTEGER NOT NULL,
    server TEXT NOT NULL,
    n      INTEGER DEFAULT 0,
    sum_ms REAL DEFAULT 0,
    max_ms REAL DEFAULT 0,
    PRIMARY KEY (minute, server)
) WITHOUT ROWID;

-- Ping-Ergebnisse je Minute und Ziel ('gateway', 'provider', 'inet:<ip>')
CREATE TABLE IF NOT EXISTS net_ping (
    minute INTEGER NOT NULL,
    target TEXT NOT NULL,
    ip     TEXT,
    sent   INTEGER DEFAULT 0,
    lost   INTEGER DEFAULT 0,
    sum_ms REAL DEFAULT 0,
    min_ms REAL,
    max_ms REAL,
    PRIMARY KEY (minute, target)
) WITHOUT ROWID;
"""

FLOW_RETENTION_DAYS = 7      # net_flows is the largest table; 7 days are enough for this page
MAX_SPREAD = 86400           # spread long flows over at most the last 24 h
GW_MIN = 5                   # a MAC counts as router after this many IPv4 flows to the internet
WINDOWS = (300, 900, 3600, 21600, 86400)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _is_wan(peer):
    return not peer.startswith("lan:") and peer != "mcast"


# ---------------------------------------------------------------------------
# Collector: runs in the ingest thread
# ---------------------------------------------------------------------------

class Collector:
    def __init__(self):
        self.intel = None
        self.flows = defaultdict(lambda: [0, 0, 0])    # (minute, device, peer) -> [up, down, flows]
        self.dns_agg = {}                              # (minute, server) -> [n, sum_ms, max_ms]
        self.dns_pending = {}                          # (flow_id, dns id) -> (time, server)
        self.gw_count = defaultdict(int)               # MAC -> IPv4 flows to the internet via it
        self.mac_v4 = {}                               # device MAC -> its IPv4 address
        self.peer_cache = {}

    # --- flows -------------------------------------------------------------

    def _gateway(self, mac):
        return bool(mac) and self.gw_count.get(mac, 0) >= GW_MIN

    def _peer(self, ip):
        p = self.peer_cache.get(ip)
        if p is None:
            info = self.intel.asn_info(ip) if self.intel else None
            p = "AS%d" % info["asn"] if info and info.get("asn") else "ext"
            if len(self.peer_cache) > 50000:
                self.peer_cache.clear()
            self.peer_cache[ip] = p
        return p

    def _dev_key(self, ip, mac):
        if ":" in ip and mac and mac in self.mac_v4:
            return self.mac_v4[mac]
        return ip

    def flow(self, ev, smac, dmac, ts):
        f = ev.get("flow") or {}
        to_server, to_client = int(f.get("bytes_toserver") or 0), int(f.get("bytes_toclient") or 0)
        if to_server + to_client <= 0:
            return
        src, dst = ev.get("src_ip"), ev.get("dest_ip")
        if not src or not dst:
            return
        ks, kd = addr_kind(src), addr_kind(dst)
        if ks == "remote" and kd == "remote":
            # IPv6 (or other global addresses) of local devices: decide via the router MAC
            gs, gd = self._gateway(smac), self._gateway(dmac)
            if gd and not gs:
                ks = "device"
            elif gs and not gd:
                kd = "device"
            else:
                return
        elif ks == "device" and kd == "remote" and ":" not in src:
            if dmac:
                self.gw_count[dmac] += 1
                if len(self.gw_count) > 5000:
                    self.gw_count = defaultdict(int, {m: n for m, n in self.gw_count.items() if n >= GW_MIN})
            if smac and not self._gateway(smac):
                self.mac_v4[smac] = src
                if len(self.mac_v4) > 20000:
                    self.mac_v4.clear()
        if ks == "device":
            dev, mac, other, omac, okind, up, down = src, smac, dst, dmac, kd, to_server, to_client
        elif kd == "device":
            dev, mac, other, omac, okind, up, down = dst, dmac, src, smac, ks, to_client, to_server
        else:
            return
        if okind == "remote":
            peer = self._peer(other)
        elif okind == "device":
            peer = "lan:" + self._dev_key(other, omac)
        elif okind == "group":
            peer = "mcast"
        else:
            return
        dev = self._dev_key(dev, mac)
        start = _float_ts(f.get("start")) or ts
        end = _float_ts(f.get("end")) or ts
        if end < start:
            start, end = end, start
        start = max(start, end - MAX_SPREAD)
        m0, m1 = int(start) - int(start) % 60, int(end) - int(end) % 60
        if m0 == m1 or end - start < 1:
            t = self.flows[(m1, dev, peer)]
            t[0] += up
            t[1] += down
            t[2] += 1
            return
        dur = end - start
        given_up = given_down = 0
        m = m0
        while m <= m1:
            part = (min(end, m + 60) - max(start, m)) / dur
            if m == m1:
                u, d = up - given_up, down - given_down
            else:
                u, d = int(up * part), int(down * part)
            given_up += u
            given_down += d
            t = self.flows[(m, dev, peer)]
            t[0] += u
            t[1] += d
            if m == m1:
                t[2] += 1
            m += 60

    # --- DNS ---------------------------------------------------------------

    def dns(self, ev, ts_float):
        d = ev.get("dns") or {}
        typ = d.get("type")
        key = (ev.get("flow_id"), d.get("id"))
        if key[0] is None or key[1] is None:
            return
        if typ in ("query", "request"):
            if key not in self.dns_pending:
                self.dns_pending[key] = (ts_float, ev.get("dest_ip"))
                if len(self.dns_pending) > 20000:
                    cut = ts_float - 30
                    self.dns_pending = {k: v for k, v in self.dns_pending.items() if v[0] >= cut}
        elif typ in ("answer", "response"):
            p = self.dns_pending.pop(key, None)
            if not p or not p[1]:
                return
            ms = (ts_float - p[0]) * 1000
            if not 0 <= ms < 10000:
                return
            minute = int(p[0]) - int(p[0]) % 60
            a = self.dns_agg.get((minute, p[1]))
            if a is None:
                self.dns_agg[(minute, p[1])] = [1, ms, ms]
            else:
                a[0] += 1
                a[1] += ms
                a[2] = max(a[2], ms)

    # --- storage -----------------------------------------------------------

    def flush(self, c):
        if self.flows:
            c.executemany(
                "INSERT INTO net_flows(minute, device, peer, up, down, flows) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(minute, device, peer) DO UPDATE SET up=up+excluded.up, "
                "down=down+excluded.down, flows=flows+excluded.flows",
                [(k[0], k[1], k[2], v[0], v[1], v[2]) for k, v in self.flows.items()])
            self.flows.clear()
        if self.dns_agg:
            c.executemany(
                "INSERT INTO net_dns(minute, server, n, sum_ms, max_ms) VALUES(?,?,?,?,?) "
                "ON CONFLICT(minute, server) DO UPDATE SET n=n+excluded.n, sum_ms=sum_ms+excluded.sum_ms, "
                "max_ms=MAX(max_ms, excluded.max_ms)",
                [(k[0], k[1], v[0], v[1], v[2]) for k, v in self.dns_agg.items()])
            self.dns_agg.clear()


_ts_cache = {}


def _float_ts(s):
    """'2026-11-19T10:23:45.123456+0100' -> epoch with fraction (None if unreadable)."""
    if not s or len(s) < 19:
        return None
    key = s[:19] + s[-5:]
    base = _ts_cache.get(key)
    if base is None:
        try:
            base = datetime.strptime(key, "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            try:
                base = int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
            except ValueError:
                return None
        if len(_ts_cache) > 20000:
            _ts_cache.clear()
        _ts_cache[key] = base
    frac = 0.0
    if len(s) > 20 and s[19] == ".":
        digits = s[20:26]
        i = 0
        while i < len(digits) and digits[i].isdigit():
            i += 1
        if i:
            frac = int(digits[:i]) / (10 ** i)
    return base + frac


def event_time(ev):
    return _float_ts(ev.get("timestamp")) or time.time()


def cleanup(c, retention_days):
    now = int(time.time())
    c.execute("DELETE FROM net_flows WHERE minute < ?", (now - min(retention_days, FLOW_RETENTION_DAYS) * 86400,))
    c.execute("DELETE FROM net_dns WHERE minute < ?", (now - retention_days * 86400,))
    c.execute("DELETE FROM net_ping WHERE minute < ?", (now - retention_days * 86400,))


# ---------------------------------------------------------------------------
# Prober: optional active latency measurement
# ---------------------------------------------------------------------------

IP_RECVERR = getattr(socket, "IP_RECVERR", 11)
MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)
SO_EE_ORIGIN_ICMP = 2
INTERVAL = 10
DEVICE_INTERVAL = 30
MAX_DEVICES = 40
TRACE_EVERY = 3600
DEFAULT_TARGETS = ["1.1.1.1", "9.9.9.9"]


def default_gateway():
    """IPv4 default route of this machine, from /proc/net/route."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<I", int(p[2], 16)))
    except (OSError, ValueError):
        pass
    return None


def _icmp_socket():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)


def icmp_available():
    try:
        _icmp_socket().close()
        return True, None
    except OSError as e:
        return False, str(e)


def ping_many(ips, timeout=1.0, ttl=None):
    """ICMP echo to several IPv4 addresses at once. Returns {ip: (rtt_ms or None, responder)}.
    With ttl set, a 'time exceeded' answer counts too and names the router at that hop."""
    socks, out = {}, {}
    try:
        for ip in ips:
            try:
                s = _icmp_socket()
                s.setblocking(False)
                if ttl:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                    s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
                s.sendto(struct.pack("!BBHHH", 8, 0, 0, 0, 1) + b"suricata-dashboard", (ip, 0))
                socks[s.fileno()] = (s, ip, time.monotonic())
            except OSError:
                out[ip] = (None, None)
        poller = select.poll()
        for fd in socks:
            poller.register(fd, select.POLLIN | select.POLLERR)
        deadline = time.monotonic() + timeout
        while socks and time.monotonic() < deadline:
            for fd, evmask in poller.poll(max(1, int((deadline - time.monotonic()) * 1000))):
                s, ip, t0 = socks[fd]
                rtt = (time.monotonic() - t0) * 1000
                done = None
                try:
                    if evmask & select.POLLERR:
                        _, anc, _, _ = s.recvmsg(512, 512, MSG_ERRQUEUE)
                        for level, typ, data in anc:
                            if level == socket.IPPROTO_IP and typ == IP_RECVERR and len(data) >= 24:
                                _, origin, icmp_type, _, _, _, _ = struct.unpack("=IBBBBII", data[:16])
                                if origin == SO_EE_ORIGIN_ICMP and icmp_type == 11:
                                    done = (rtt, socket.inet_ntoa(data[20:24]))
                                else:
                                    done = (None, None)
                    else:
                        data, addr = s.recvfrom(1024)
                        if data and data[0] == 0:
                            done = (rtt, addr[0])
                except OSError:
                    done = (None, None)
                if done is not None:
                    out[ip] = done
                    poller.unregister(fd)
                    s.close()
                    del socks[fd]
    finally:
        for s, ip, _ in socks.values():
            out.setdefault(ip, (None, None))
            s.close()
    return out


def tcp_many(targets, timeout=1.0):
    """Time to connection set-up (or refusal, which is just as fast) for [(ip, port)]."""
    socks, out = {}, {}
    for ip, port in targets:
        try:
            s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            s.connect_ex((ip, port))
            socks[s.fileno()] = (s, ip, time.monotonic())
        except OSError:
            out[ip] = (None, None)
    poller = select.poll()
    for fd in socks:
        poller.register(fd, select.POLLOUT)
    deadline = time.monotonic() + timeout
    while socks and time.monotonic() < deadline:
        for fd, _ in poller.poll(max(1, int((deadline - time.monotonic()) * 1000))):
            s, ip, t0 = socks.pop(fd)
            rtt = (time.monotonic() - t0) * 1000
            err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            out[ip] = (rtt, ip) if err in (0, 111) else (None, None)   # 111 = ECONNREFUSED
            poller.unregister(fd)
            s.close()
    for s, ip, _ in socks.values():
        out[ip] = (None, None)
        s.close()
    return out


class Series:
    """Last results of one target (for the live numbers on the page)."""
    __slots__ = ("ip", "hist")

    def __init__(self, ip):
        self.ip = ip
        self.hist = deque(maxlen=30)     # (time, rtt or None)

    def summary(self):
        vals = [r for _, r in self.hist if r is not None]
        n = len(self.hist)
        if not n:
            return None
        return {"ip": self.ip, "last": round(self.hist[-1][1], 1) if self.hist[-1][1] is not None else None,
                "avg": round(sum(vals) / len(vals), 1) if vals else None,
                "min": round(min(vals), 1) if vals else None, "max": round(max(vals), 1) if vals else None,
                "loss": round(100 * (n - len(vals)) / n, 1), "n": n, "t": int(self.hist[-1][0])}


class Prober(threading.Thread):
    def __init__(self, cfg, connect, intel, devices_fn):
        super().__init__(daemon=True, name="netperf-ping")
        self.cfg, self.connect, self.intel, self.devices_fn = cfg, connect, intel, devices_fn
        self.lock = threading.Lock()
        self.mode = None            # "icmp" | "tcp"
        self.error = None
        self.targets = {}           # target id -> Series
        self.devices = {}           # device ip -> Series
        self.hops = []              # [{"ttl", "ip", "ms"}]
        self.provider = None
        self.traced = 0
        self.agg = {}               # (minute, target) -> [ip, sent, lost, sum, min, max]
        self.last_dev = 0

    def enabled(self):
        return bool(self.cfg.get("netperf_ping"))

    def internet_targets(self):
        t = self.cfg.get("netperf_ping_targets")
        if not isinstance(t, list) or not t:
            t = DEFAULT_TARGETS
        return [x for x in t if isinstance(x, str)][:5]

    def run(self):
        while True:
            t0 = time.time()
            try:
                if self.enabled():
                    self.round()
                elif self.mode or self.targets:
                    with self.lock:
                        self.mode = self.error = self.provider = None
                        self.targets, self.devices, self.hops = {}, {}, []
                        self.traced = 0
                self.flush()
            except Exception:
                log.exception("Fehler bei der Latenzmessung")
            time.sleep(max(1.0, INTERVAL - (time.time() - t0)))

    def round(self):
        now = time.time()
        if self.mode is None:
            ok, err = icmp_available()
            self.mode = "icmp" if ok else "tcp"
            self.error = None if ok else err
            if not ok:
                log.info("Latenzmessung: ICMP ohne root nicht erlaubt (%s), nutze TCP-Verbindungsaufbau", err)
        if self.mode == "icmp" and (now - self.traced > TRACE_EVERY or (self.provider is None and now - self.traced > 300)):
            self.trace()
        targets = {}
        gw = default_gateway()
        if gw:
            targets["gateway"] = gw
        if self.provider:
            targets["provider"] = self.provider
        for ip in self.internet_targets():
            targets["inet:" + ip] = ip
        res = self.measure(targets.values(), {ip: (53 if tid == "gateway" else 443) for tid, ip in targets.items()})
        minute = int(now) - int(now) % 60
        with self.lock:
            for tid, ip in targets.items():
                rtt = res.get(ip, (None, None))[0]
                s = self.targets.get(tid)
                if s is None or s.ip != ip:
                    s = self.targets[tid] = Series(ip)
                s.hist.append((now, rtt))
                a = self.agg.setdefault((minute, tid), [ip, 0, 0, 0.0, None, None])
                a[1] += 1
                if rtt is None:
                    a[2] += 1
                else:
                    a[3] += rtt
                    a[4] = rtt if a[4] is None else min(a[4], rtt)
                    a[5] = rtt if a[5] is None else max(a[5], rtt)
            for tid in [t for t in self.targets if t not in targets]:
                del self.targets[tid]
        if self.mode == "icmp" and self.cfg.get("netperf_ping_devices", True) and now - self.last_dev >= DEVICE_INTERVAL:
            self.last_dev = now
            devs = [ip for ip in (self.devices_fn() or []) if ":" not in ip and ip != gw][:MAX_DEVICES]
            res = ping_many(devs, timeout=1.0) if devs else {}
            with self.lock:
                for ip in devs:
                    s = self.devices.get(ip)
                    if s is None:
                        s = self.devices[ip] = Series(ip)
                    s.hist.append((now, res.get(ip, (None, None))[0]))
                for ip in [d for d, s in self.devices.items() if now - s.hist[-1][0] > 600]:
                    del self.devices[ip]

    def measure(self, ips, ports):
        ips = list(dict.fromkeys(ips))
        if self.mode == "icmp":
            return ping_many(ips, timeout=1.5)
        return tcp_many([(ip, ports.get(ip, 443)) for ip in ips], timeout=1.5)

    def trace(self):
        """Hops to the first internet target; the first one outside the private networks is the
        provider's router."""
        self.traced = time.time()
        target = self.internet_targets()[0]
        hops, provider = [], None
        for ttl in range(1, 11):
            rtt, who = ping_many([target], timeout=1.0, ttl=ttl).get(target, (None, None))
            hops.append({"ttl": ttl, "ip": who, "ms": round(rtt, 1) if rtt is not None else None})
            if who and provider is None:
                try:
                    a = ipaddress.ip_address(who)
                    if a.is_global or a in CGNAT:
                        provider = who
                except ValueError:
                    pass
            if who == target:
                break
        with self.lock:
            self.hops = hops
            if provider and provider != target:
                self.provider = provider
            elif provider is None:
                self.provider = None

    def flush(self):
        now = int(time.time())
        cur = now - now % 60
        with self.lock:
            done = {k: v for k, v in self.agg.items() if k[0] < cur}
            for k in done:
                del self.agg[k]
        if not done:
            return
        c = self.connect(self.cfg["db_path"])
        try:
            with c:
                c.executemany(
                    "INSERT OR REPLACE INTO net_ping(minute, target, ip, sent, lost, sum_ms, min_ms, max_ms) "
                    "VALUES(?,?,?,?,?,?,?,?)", [(k[0], k[1]) + tuple(v) for k, v in done.items()])
        finally:
            c.close()

    def state(self):
        with self.lock:
            prov = None
            if self.provider:
                info = self.intel.asn_info(self.provider) if self.intel else None
                prov = {"ip": self.provider,
                        "asn": ("AS%d" % info["asn"]) if info else None,
                        "name": (info.get("short") or info.get("name")) if info else None}
            return {
                "enabled": self.enabled(), "mode": self.mode, "error": self.error,
                "targets": {k: s.summary() for k, s in self.targets.items()},
                "devices": {k: s.summary() for k, s in self.devices.items()},
                "hops": list(self.hops), "provider": prov,
            }


# ---------------------------------------------------------------------------
# Query for the page
# ---------------------------------------------------------------------------

def asn_label(intel, peer):
    if not peer.startswith("AS") or not intel or not getattr(intel, "asn", None):
        return None, None
    try:
        raw = intel.asn.names.get(int(peer[2:]), "")
    except ValueError:
        return None, None
    name, _, cc = raw.partition("\t")
    short = name.split(" - ", 1)[1] if " - " in name else name
    return short or None, cc or None


def _bucket(window):
    return 60 if window <= 3600 else 300 if window <= 21600 else 900


def _sensor_rates(c, since):
    """[(minute, bytes since the previous counter reading)] from sensor_stats."""
    rows = c.execute("SELECT minute, bytes, uptime FROM sensor_stats WHERE minute >= ? AND bytes IS NOT NULL "
                     "ORDER BY minute", (since - 120,)).fetchall()
    out = []
    for a, b in zip(rows, rows[1:]):
        d = b["bytes"] - a["bytes"]
        if d < 0 or (b["uptime"] is not None and a["uptime"] is not None and b["uptime"] < a["uptime"]):
            continue
        if b["minute"] >= since:
            out.append((b["minute"], d, b["minute"] - a["minute"]))
    return out


def query(c, cfg, window, intel, prober_state, sensor_extra):
    now = time.time()
    if window not in WINDOWS:
        raise ValueError("window muss einer von %s sein" % (WINDOWS,))
    bucket = _bucket(window)
    since = int(now - window)
    since -= since % 60
    span = max(60.0, now - since)
    cap_down = float(cfg.get("wan_down_mbit") or 0) * 1e6
    cap_up = float(cfg.get("wan_up_mbit") or 0) * 1e6

    # --- volumes per device and destination
    rows = c.execute("SELECT device, peer, SUM(up) up, SUM(down) down, SUM(flows) flows FROM net_flows "
                     "WHERE minute >= ? GROUP BY device, peer", (since,)).fetchall()
    devices, peers, links = {}, {}, []
    tot = {"wan_up": 0, "wan_down": 0, "lan": 0, "mcast": 0, "flows": 0}
    for r in rows:
        up, down = r["up"] or 0, r["down"] or 0
        d = devices.setdefault(r["device"], {"key": r["device"], "wan_up": 0, "wan_down": 0, "lan_up": 0,
                                             "lan_down": 0, "flows": 0, "peers": []})
        d["flows"] += r["flows"] or 0
        tot["flows"] += r["flows"] or 0
        peer = r["peer"]
        if _is_wan(peer):
            d["wan_up"] += up
            d["wan_down"] += down
            tot["wan_up"] += up
            tot["wan_down"] += down
            p = peers.setdefault(peer, {"key": peer, "up": 0, "down": 0, "devices": 0, "flows": 0})
            p["up"] += up
            p["down"] += down
            p["devices"] += 1
            p["flows"] += r["flows"] or 0
            links.append({"device": r["device"], "peer": peer, "up": up, "down": down})
        elif peer == "mcast":
            tot["mcast"] += up + down
        else:
            d["lan_up"] += up
            d["lan_down"] += down
            tot["lan"] += up + down   # each LAN flow is stored once, at the device that opened it
            d["peers"].append({"peer": peer, "up": up, "down": down})
    for p in peers.values():
        p["name"], p["cc"] = asn_label(intel, p["key"])

    # --- time series
    series = {}

    def slot(t):
        b = int(t) - int(t) % bucket
        s = series.get(b)
        if s is None:
            s = series[b] = {"t": b, "down": 0, "up": 0, "lan": 0, "sensor": None, "sensor_s": 0}
        return s

    for r in c.execute("SELECT minute, peer, SUM(up) up, SUM(down) down FROM net_flows WHERE minute >= ? "
                       "GROUP BY minute, peer = 'mcast' OR peer LIKE 'lan:%'", (since,)):
        s = slot(r["minute"])
        if _is_wan(r["peer"]):
            s["down"] += r["down"] or 0
            s["up"] += r["up"] or 0
        else:
            s["lan"] += (r["up"] or 0) + (r["down"] or 0)
    sensor_total = 0
    sensor_seen = 0
    for minute, nbytes, dt in _sensor_rates(c, since):
        s = slot(minute)
        s["sensor"] = (s["sensor"] or 0) + nbytes
        s["sensor_s"] += dt
        sensor_total += nbytes
        sensor_seen += dt
    # peak minute on the WAN line
    peak = c.execute("SELECT MAX(d) pd, MAX(u) pu FROM (SELECT SUM(down) d, SUM(up) u FROM net_flows "
                     "WHERE minute >= ? AND peer != 'mcast' AND peer NOT LIKE 'lan:%' GROUP BY minute)",
                     (since,)).fetchone()

    # latency series
    for r in c.execute("SELECT minute, target, SUM(sent) sent, SUM(lost) lost, SUM(sum_ms) s FROM net_ping "
                       "WHERE minute >= ? GROUP BY minute, target", (since,)):
        s = slot(r["minute"])
        kind = "inet" if r["target"].startswith("inet:") else r["target"]
        acc = s.setdefault("_" + kind, [0, 0, 0.0])
        acc[0] += r["sent"] or 0
        acc[1] += r["lost"] or 0
        acc[2] += r["s"] or 0
    for r in c.execute("SELECT minute, SUM(n) n, SUM(sum_ms) s FROM net_dns WHERE minute >= ? GROUP BY minute",
                       (since,)):
        s = slot(r["minute"])
        acc = s.setdefault("_dns", [0, 0.0])
        acc[0] += r["n"]
        acc[1] += r["s"]
    out_series = []
    for b in sorted(series):
        s = series[b]
        dur = min(bucket, max(1, now - b))
        e = {"t": b, "down": round(s["down"] * 8 / dur), "up": round(s["up"] * 8 / dur),
             "lan": round(s["lan"] * 8 / dur), "sensor": round(s["sensor"] * 8 / s["sensor_s"]) if s["sensor_s"] else None}
        for kind in ("gateway", "provider", "inet"):
            acc = s.get("_" + kind)
            if acc and acc[0] > acc[1]:
                e[kind] = round(acc[2] / (acc[0] - acc[1]), 1)
            if acc and acc[0]:
                e[kind + "_loss"] = round(100 * acc[1] / acc[0], 1)
        acc = s.get("_dns")
        if acc and acc[0]:
            e["dns"] = round(acc[1] / acc[0], 1)
        out_series.append(e)

    # --- DNS servers
    dns = [dict(server=r["server"], n=r["n"], avg=round(r["s"] / r["n"], 1) if r["n"] else None,
                max=round(r["mx"], 1))
           for r in c.execute("SELECT server, SUM(n) n, SUM(sum_ms) s, MAX(max_ms) mx FROM net_dns WHERE minute >= ? "
                              "GROUP BY server ORDER BY n DESC LIMIT 8", (since,))]

    # --- ping summary over the window
    ping_win = {}
    for r in c.execute("SELECT target, ip, SUM(sent) sent, SUM(lost) lost, SUM(sum_ms) s, MIN(min_ms) mn, "
                       "MAX(max_ms) mx FROM net_ping WHERE minute >= ? GROUP BY target", (since,)):
        ok = (r["sent"] or 0) - (r["lost"] or 0)
        ping_win[r["target"]] = {"ip": r["ip"], "sent": r["sent"], "avg": round(r["s"] / ok, 1) if ok else None,
                                 "min": r["mn"], "max": r["mx"],
                                 "loss": round(100 * (r["lost"] or 0) / r["sent"], 1) if r["sent"] else None}

    # --- rates, utilisation, estimate for connections still running
    flow_total = tot["wan_up"] + tot["wan_down"] + tot["lan"] + tot["mcast"]
    wan = {"down_bps": tot["wan_down"] * 8 / span, "up_bps": tot["wan_up"] * 8 / span,
           "peak_down_bps": (peak["pd"] or 0) * 8 / 60 if peak else 0,
           "peak_up_bps": (peak["pu"] or 0) * 8 / 60 if peak else 0}
    unattributed = 0
    if sensor_seen:
        # the sensor counters end at the last stats event; compare over the same stretch
        sensor_bps = sensor_total * 8 / sensor_seen
        wan["sensor_bps"] = sensor_bps
        unattributed = max(0.0, sensor_bps - flow_total * 8 / span)
    wan_flow = tot["wan_up"] + tot["wan_down"]
    ref = c.execute("SELECT SUM(CASE WHEN peer != 'mcast' AND peer NOT LIKE 'lan:%' THEN down ELSE 0 END) d, "
                    "SUM(CASE WHEN peer != 'mcast' AND peer NOT LIKE 'lan:%' THEN up ELSE 0 END) u, "
                    "SUM(up + down) a FROM net_flows WHERE minute >= ?", (int(now) - 3600,)).fetchone()
    wan_share = ((ref["d"] or 0) + (ref["u"] or 0)) / ref["a"] if ref and ref["a"] else 1.0
    down_share = (ref["d"] or 0) / ((ref["d"] or 0) + (ref["u"] or 0)) if ref and (ref["d"] or ref["u"]) else 0.85
    wan["running_bps"] = unattributed * wan_share
    wan["est_down_bps"] = wan["down_bps"] + wan["running_bps"] * down_share
    wan["est_up_bps"] = wan["up_bps"] + wan["running_bps"] * (1 - down_share)
    wan["estimated"] = wan["running_bps"] > 0.1 * max(1.0, (wan_flow * 8 / span))
    for k in ("down_bps", "up_bps", "peak_down_bps", "peak_up_bps", "sensor_bps", "running_bps",
              "est_down_bps", "est_up_bps"):
        if k in wan:
            wan[k] = round(wan[k])
    wan["util_down"] = round(100 * wan["est_down_bps"] / cap_down, 1) if cap_down else None
    wan["util_up"] = round(100 * wan["est_up_bps"] / cap_up, 1) if cap_up else None
    wan["peak_util_down"] = round(100 * wan["peak_down_bps"] / cap_down, 1) if cap_down else None
    wan["peak_util_up"] = round(100 * wan["peak_up_bps"] / cap_up, 1) if cap_up else None
    sat_minutes = None
    if cap_down or cap_up:
        lim_d = cap_down * 60 / 8 * 0.9 if cap_down else float("inf")
        lim_u = cap_up * 60 / 8 * 0.9 if cap_up else float("inf")
        sat_minutes = c.execute(
            "SELECT COUNT(*) FROM (SELECT SUM(down) d, SUM(up) u FROM net_flows WHERE minute >= ? "
            "AND peer != 'mcast' AND peer NOT LIKE 'lan:%' GROUP BY minute HAVING d >= ? OR u >= ?)",
            (since, lim_d, lim_u)).fetchone()[0]
    wan["saturated_minutes"] = sat_minutes

    for d in devices.values():
        d["down_bps"] = round(d["wan_down"] * 8 / span)
        d["up_bps"] = round(d["wan_up"] * 8 / span)
        d["lan_bps"] = round((d["lan_up"] + d["lan_down"]) * 8 / span)
        d["share_down"] = round(100 * d["wan_down"] / tot["wan_down"], 1) if tot["wan_down"] else 0
        d["share_up"] = round(100 * d["wan_up"] / tot["wan_up"], 1) if tot["wan_up"] else 0
        d["peers"].sort(key=lambda x: -(x["up"] + x["down"]))
        d["peers"] = d["peers"][:10]
    for p in peers.values():
        p["down_bps"] = round(p["down"] * 8 / span)
        p["up_bps"] = round(p["up"] * 8 / span)

    result = {
        "now": now, "window": window, "bucket": bucket, "since": since,
        "capacity": {"down_bps": cap_down or None, "up_bps": cap_up or None},
        "wan": wan, "totals": {"wan_up": tot["wan_up"], "wan_down": tot["wan_down"], "lan": tot["lan"],
                               "mcast": tot["mcast"], "flows": tot["flows"],
                               "lan_bps": round(tot["lan"] * 8 / span)},
        "devices": sorted(devices.values(), key=lambda d: -(d["wan_up"] + d["wan_down"] + d["lan_up"] + d["lan_down"])),
        "peers": sorted(peers.values(), key=lambda p: -(p["up"] + p["down"])),
        "links": links, "series": out_series, "dns": dns, "ping_window": ping_win,
        "ping": prober_state, "sensor": sensor_extra,
    }
    result["hints"] = hints(result)
    return result


def _pct(vals, q):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    return vals[min(len(vals) - 1, int(q * len(vals)))]


def hints(r):
    """Bottlenecks as codes with values; the page turns them into text."""
    out = []
    wan, cap = r["wan"], r["capacity"]
    top_down = max(r["devices"], key=lambda d: d["wan_down"], default=None)
    top_up = max(r["devices"], key=lambda d: d["wan_up"], default=None)
    if not cap["down_bps"] and not cap["up_bps"]:
        out.append({"code": "no_capacity", "level": "info", "seg": "wan"})
    for dirn, top, key in (("down", top_down, "wan_down"), ("up", top_up, "wan_up")):
        util, peak = wan.get("util_" + dirn), wan.get("peak_util_" + dirn)
        if util is None:
            continue
        level = "high" if util >= 85 else "medium" if (peak or 0) >= 90 or util >= 70 else None
        if level:
            share = None
            if top and r["totals"]["wan_" + dirn]:
                share = round(100 * top[key] / r["totals"]["wan_" + dirn])
            out.append({"code": "wan_" + dirn, "level": level, "seg": "wan", "util": util, "peak": peak,
                        "minutes": wan.get("saturated_minutes"), "dev": top["key"] if top and share else None,
                        "share": share})
    # latency along the path (window averages from the prober)
    pw = r["ping_window"]
    gw, prov = pw.get("gateway"), pw.get("provider")
    inet = [v for k, v in pw.items() if k.startswith("inet:") and v.get("avg") is not None]
    inet_avg = sum(v["avg"] for v in inet) / len(inet) if inet else None
    inet_loss = max((v["loss"] or 0 for v in inet), default=None)
    if gw and gw.get("avg") is not None and (gw["avg"] > 20 or (gw.get("loss") or 0) > 2):
        out.append({"code": "gw_latency", "level": "high" if gw["avg"] > 50 or (gw.get("loss") or 0) > 5 else "medium",
                    "seg": "lan", "ms": gw["avg"], "loss": gw.get("loss")})
    base = gw["avg"] if gw and gw.get("avg") is not None else 0
    if prov and prov.get("avg") is not None and prov["avg"] - base > 50:
        out.append({"code": "provider_latency", "level": "high" if prov["avg"] - base > 100 else "medium",
                    "seg": "wan", "ms": prov["avg"], "extra": round(prov["avg"] - base, 1)})
    pbase = prov["avg"] if prov and prov.get("avg") is not None else base
    if inet_avg is not None and inet_avg - pbase > 80:
        out.append({"code": "inet_latency", "level": "medium", "seg": "inet", "ms": round(inet_avg, 1),
                    "extra": round(inet_avg - pbase, 1)})
    if inet_loss is not None and inet_loss > 2:
        out.append({"code": "loss", "level": "high" if inet_loss > 5 else "medium", "seg": "wan", "loss": inet_loss})
    # bufferbloat: latency under load against the quiet baseline
    cap_d, cap_u = cap["down_bps"], cap["up_bps"]
    if cap_d or cap_u:
        key = "provider" if any(s.get("provider") is not None for s in r["series"]) else "inet"
        quiet, busy = [], []
        for s in r["series"]:
            v = s.get(key)
            if v is None:
                continue
            load = max(s["down"] / cap_d if cap_d else 0, s["up"] / cap_u if cap_u else 0)
            (busy if load >= 0.7 else quiet if load < 0.3 else []).append(v)
        q, b = _pct(quiet, 0.2), _pct(busy, 0.5)
        if q is not None and b is not None and len(busy) >= 2 and b - q > 60:
            out.append({"code": "bufferbloat", "level": "high" if b - q > 200 else "medium", "seg": "wan",
                        "base": round(q, 1), "load": round(b, 1)})
    # devices with poor connection to the router (WLAN?)
    for ip, s in ((r["ping"] or {}).get("devices") or {}).items():
        # no answer at all: the device blocks ping (Windows firewall) or sleeps, not a bottleneck
        if not s or s["n"] < 4 or s["avg"] is None or s["loss"] >= 90:
            continue
        if s["avg"] > 50 or s["loss"] > 20:
            out.append({"code": "dev_latency", "level": "medium", "seg": "dev", "dev": ip,
                        "ms": s["avg"], "loss": s["loss"]})
    for d in r["dns"]:
        if d["n"] >= 10 and d["avg"] is not None and d["avg"] > 150:
            out.append({"code": "dns_slow", "level": "medium", "seg": "dns", "server": d["server"], "ms": d["avg"]})
    sen = r["sensor"] or {}
    if sen.get("drop_pct") is not None and sen["drop_pct"] > 1:
        out.append({"code": "sensor_drops", "level": "high" if sen["drop_pct"] > 5 else "medium", "seg": "sensor",
                    "pct": sen["drop_pct"]})
    if sen.get("load") is not None and sen["load"] > 0.9:
        out.append({"code": "cpu", "level": "medium", "seg": "sensor", "load": round(sen["load"] * 100)})
    if wan.get("estimated") and r["window"] <= 900:
        out.append({"code": "running", "level": "info", "seg": "wan", "bps": wan.get("running_bps")})
    order = {"high": 0, "medium": 1, "info": 2}
    out.sort(key=lambda h: order[h["level"]])
    return out


def cpu_load():
    try:
        return os.getloadavg()[0] / (os.cpu_count() or 1)
    except (OSError, AttributeError):
        return None
