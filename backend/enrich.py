"""
Suricata Dashboard - Anreicherung und Heuristiken (nur Python-Standardbibliothek)

* random_label():  wirkt ein Domain-Name zufaellig erzeugt (DGA)?
* beacon():        sind Verbindungen auffaellig regelmaessig (Command-and-Control)?
* cert_info():     Zertifikat aus einem tls-Event (selbstsigniert, abgelaufen, sehr neu)
* parse_stats():   Zaehler aus einem stats-Event von Suricata (Paketverluste, Speicher)

Alles absichtlich einfach und nachvollziehbar: jede Bewertung laesst sich mit Zahlen begruenden.
"""

import math
import statistics
from collections import Counter
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# DGA: zufaellig wirkende Domain-Namen
# ---------------------------------------------------------------------------

VOWELS = set("aeiouy")
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".arpa", ".internal", ".localdomain", ".box", ".intranet",
                  ".home.arpa", ".localhost", ".fritz.box", ".speedport.ip", ".corp")
SLD2 = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gv"}


def entropy(s):
    """Shannon-Entropie in Bit pro Zeichen."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def registered_label(name):
    """'a.b.xkqjzvwp.com' -> 'xkqjzvwp' (das Label vor der Domain-Endung), sonst None."""
    n = (name or "").strip().rstrip(".").lower()
    if not n or "." not in n or n.endswith(LOCAL_SUFFIXES) or ":" in n:
        return None
    parts = n.split(".")
    if parts[-1].isdigit():          # IPv4-Adresse oder in-addr
        return None
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SLD2:
        return parts[-3]
    return parts[-2]


def random_label(name):
    """True, wenn das registrierte Label nach einem Domain-Generierungs-Algorithmus aussieht.
    Kriterien (alle noetig): mind. 10 Zeichen, hohe Entropie fuer die Laenge, kaum Vokale oder
    lange Konsonantenketten bzw. Ziffern mitten zwischen Buchstaben. Woerter, Marken und
    Bindestrich-Namen ('my-cool-shop') fallen so fast immer heraus."""
    label = registered_label(name)
    if not label or len(label) < 10 or "-" in label or label.startswith("xn--"):
        return False
    letters = [c for c in label if c.isalpha()]
    if len(letters) < 6:
        return False
    ent = entropy(label)
    if ent < 0.82 * math.log2(min(len(label), 36)):
        return False
    vowel_ratio = sum(1 for c in letters if c in VOWELS) / len(letters)
    run = best = 0
    for c in label:
        run = run + 1 if c.isalpha() and c not in VOWELS else 0
        best = max(best, run)
    digit_switches = sum(1 for a, b in zip(label, label[1:]) if a.isdigit() != b.isdigit())
    return vowel_ratio < 0.22 or best >= 5 or digit_switches >= 3


# ---------------------------------------------------------------------------
# Beaconing: regelmaessige Verbindungen
# ---------------------------------------------------------------------------

BEACON_MIN_CONNS = 10        # so viele Verbindungsanfaenge mindestens
BEACON_MIN_INTERVAL = 10     # kuerzere Abstaende sind normales "Geplapper"
BEACON_MIN_SPAN = 3600       # ueber mindestens eine Stunde
BEACON_REGULAR = 0.8         # Anteil der Abstaende, die zum typischen Abstand passen


def beacon(timestamps):
    """Bewertet Verbindungsanfaenge (Unix-Sekunden). Ergebnis dict oder None.
    Ein Abstand passt, wenn er hoechstens 10 % (mind. 2 s) vom Median abweicht oder ein
    Vielfaches davon ist (einzelne ausgefallene Kontakte)."""
    ts = sorted(set(int(t) for t in timestamps))
    if len(ts) < BEACON_MIN_CONNS:
        return None
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    med = statistics.median(gaps)
    span = ts[-1] - ts[0]
    if med < BEACON_MIN_INTERVAL or span < max(BEACON_MIN_SPAN, 8 * med):
        return None
    tol = max(2.0, 0.1 * med)
    fit, close = 0, []
    for g in gaps:
        k = max(1, round(g / med))
        if k <= 4 and abs(g - k * med) <= tol * k:
            fit += 1
            if k == 1:
                close.append(g)
    regular = fit / len(gaps)
    if regular < BEACON_REGULAR or len(close) < BEACON_MIN_CONNS - 2:
        return None
    jitter = statistics.pstdev(close) if len(close) > 1 else 0.0
    return {"n": len(ts), "interval": round(med, 1), "jitter": round(jitter, 1),
            "regular": round(regular, 2), "span": span, "first": ts[0], "last": ts[-1]}


# ---------------------------------------------------------------------------
# TLS-Zertifikate
# ---------------------------------------------------------------------------

CERT_NEW_DAYS = 3


def parse_cert_time(s):
    """'2026-01-31T23:59:59' (UTC) -> epoch oder None."""
    if not s or not isinstance(s, str):
        return None
    try:
        return int(datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def cert_info(tls_obj):
    """(sha1, subject, issuer, not_before, not_after) aus dem tls-Objekt eines eve-Events oder None."""
    if not isinstance(tls_obj, dict):
        return None
    fp = (tls_obj.get("fingerprint") or "").strip().lower().replace(":", "")
    if len(fp) != 40:
        return None
    return (fp, (tls_obj.get("subject") or "")[:300] or None, (tls_obj.get("issuerdn") or "")[:300] or None,
            parse_cert_time(tls_obj.get("notbefore")), parse_cert_time(tls_obj.get("notafter")))


def cert_issues(row, now):
    """Auffaelligkeiten eines Zertifikats (Zeile aus tls_certs): Liste von (stufe, text)."""
    out = []
    subj, iss = row.get("subject"), row.get("issuer")
    if subj and iss and subj == iss:
        out.append(("suspicious", "selbstsigniert"))
    nb, na = row.get("not_before"), row.get("not_after")
    seen = row.get("last_seen") or now
    if na and na < seen:
        out.append(("suspicious", "abgelaufen"))
    if nb and nb > seen:
        out.append(("suspicious", "noch nicht gültig"))
    if nb and 0 <= (row.get("first_seen") or seen) - nb < CERT_NEW_DAYS * 86400:
        out.append(("info", "erst vor kurzem ausgestellt"))
    return out


# ---------------------------------------------------------------------------
# Suricata-Statistik (stats-Events)
# ---------------------------------------------------------------------------

def _get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d if isinstance(d, (int, float)) and not isinstance(d, bool) else None


def _sum(d, *paths):
    vals = [_get(d, p) for p in paths]
    vals = [v for v in vals if v is not None]
    return int(sum(vals)) if vals else None


STATS_COLUMNS = ("uptime", "pkts", "drops", "ifdrops", "decoder_pkts", "bytes", "ips_blocked",
                 "alerts", "gaps", "memcap", "flow_memuse", "tcp_memuse")


def parse_stats(ev):
    """Zaehler eines stats-Events (Summen seit Start von Suricata) -> dict mit STATS_COLUMNS."""
    s = ev.get("stats")
    if not isinstance(s, dict):
        return None
    return {
        "uptime": _get(s, "uptime"),
        # AF_PACKET/PCAP: vom Kernel gezaehlt; bei NFQ (IPS) fehlen diese Zaehler
        "pkts": _get(s, "capture.kernel_packets"),
        "drops": _get(s, "capture.kernel_drops"),
        "ifdrops": _get(s, "capture.kernel_ifdrops"),
        "decoder_pkts": _get(s, "decoder.pkts"),
        "bytes": _get(s, "decoder.bytes"),
        "ips_blocked": _sum(s, "ips.blocked", "ips.rejected"),
        "alerts": _get(s, "detect.alert"),
        "gaps": _get(s, "tcp.reassembly_gap"),
        "memcap": _sum(s, "tcp.ssn_memcap_drop", "tcp.segment_memcap_drop", "flow.memcap",
                       "flow.emerg_mode_entered", "defrag.memcap_exception"),
        "flow_memuse": _get(s, "flow.memuse"),
        "tcp_memuse": _get(s, "tcp.memuse"),
    }


def stats_deltas(rows):
    """rows: Minuten-Schnappschuesse (sortiert). Liefert je Abstand die Zuwaechse; ein Neustart von
    Suricata (uptime oder Zaehler kleiner) beginnt neu, ohne negative Werte."""
    out = []
    prev = None
    for r in rows:
        if prev is not None:
            restart = (r["uptime"] is not None and prev["uptime"] is not None and r["uptime"] < prev["uptime"])
            d = {"minute": r["minute"], "seconds": r["minute"] - prev["minute"]}
            for k in ("pkts", "drops", "ifdrops", "decoder_pkts", "bytes", "ips_blocked", "alerts", "gaps", "memcap"):
                a, b = prev[k], r[k]
                if b is None:
                    d[k] = None
                elif restart or a is None or b < a:
                    d[k] = b if restart else 0
                else:
                    d[k] = b - a
            out.append(d)
        prev = r
    return out


def drop_pct(deltas):
    """Anteil verlorener Pakete in Prozent (Kernel-Drops / Kernel-Pakete) oder None."""
    pk = sum(d["pkts"] or 0 for d in deltas)
    dr = sum((d["drops"] or 0) + (d["ifdrops"] or 0) for d in deltas)
    if not pk:
        return None
    return round(100.0 * dr / (pk + 0.0), 3)
