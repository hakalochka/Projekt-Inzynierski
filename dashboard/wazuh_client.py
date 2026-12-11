"""Pobieranie alertów z Wazuh Indexer (OpenSearch) i przygotowanie ich do wizualizacji.

Moduł nie zależy od Streamlit, więc można go testować osobno.
"""
from __future__ import annotations

import os
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pandas as pd
import requests
import urllib3

ALERTS_INDEX = "wazuh-alerts-4.x-*"
MAX_ALERTS = 10_000          # limit pojedynczego zapytania OpenSearch
LOCAL_TZ = "Europe/Warsaw"

# Kategorie poziomów zgodne z Wazuh Dashboard (rule.level)
SEVERITY_ORDER = ["Niski (0-6)", "Średni (7-11)", "Wysoki (12-14)", "Krytyczny (15+)"]

FIELDS = [
    "timestamp", "agent.id", "agent.name", "agent.ip",
    "rule.id", "rule.level", "rule.description", "rule.groups",
    "rule.mitre.id", "rule.mitre.technique", "rule.mitre.tactic",
    "data.srcip", "data.dstuser", "GeoLocation.country_name",
    "location", "full_log",
]


@dataclass
class IndexerConfig:
    url: str = "https://localhost:9200"
    user: str = "admin"
    password: str = ""
    ca_cert: str | None = None      # ścieżka do root-ca.pem; brak = brak weryfikacji certyfikatu
    timeout: int = 30

    @classmethod
    def from_env(cls) -> "IndexerConfig":
        return cls(
            url=os.getenv("WAZUH_INDEXER_URL", cls.url),
            user=os.getenv("WAZUH_INDEXER_USER", cls.user),
            password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
            ca_cert=os.getenv("WAZUH_INDEXER_CA") or None,
        )


def severity_of(level: int) -> str:
    if level >= 15:
        return SEVERITY_ORDER[3]
    if level >= 12:
        return SEVERITY_ORDER[2]
    if level >= 7:
        return SEVERITY_ORDER[1]
    return SEVERITY_ORDER[0]


# ---------------------------------------------------------------- pobieranie

def build_query(start: datetime, end: datetime, size: int = MAX_ALERTS) -> dict:
    return {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": FIELDS,
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}
        ]}},
        "track_total_hits": True,
    }


def fetch_alerts(cfg: IndexerConfig, start: datetime, end: datetime) -> tuple[list[dict], int]:
    """Zwraca (lista dokumentów _source, łączna liczba alertów w zakresie)."""
    verify: bool | str = cfg.ca_cert if cfg.ca_cert else False
    if verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    resp = requests.post(
        f"{cfg.url.rstrip('/')}/{ALERTS_INDEX}/_search",
        json=build_query(start, end),
        auth=(cfg.user, cfg.password),
        verify=verify,
        timeout=cfg.timeout,
    )
    resp.raise_for_status()
    body = resp.json()
    hits = body.get("hits", {})
    total = hits.get("total", {}).get("value", len(hits.get("hits", [])))
    return [h["_source"] for h in hits.get("hits", [])], total


# ------------------------------------------------------------ normalizacja

def _get(doc: dict, path: str):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _join(value):
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return value


def to_dataframe(docs: list[dict]) -> pd.DataFrame:
    rows = []
    for d in docs:
        level = int(_get(d, "rule.level") or 0)
        rows.append({
            "czas": _get(d, "timestamp"),
            "agent": _get(d, "agent.name") or "?",
            "agent_id": _get(d, "agent.id"),
            "poziom": level,
            "kategoria": severity_of(level),
            "regula_id": str(_get(d, "rule.id") or ""),
            "opis": _get(d, "rule.description") or "",
            "grupy": _join(_get(d, "rule.groups")) or "",
            "mitre_id": _first(_get(d, "rule.mitre.id")),
            "mitre_technika": _first(_get(d, "rule.mitre.technique")),
            "mitre_taktyka": _first(_get(d, "rule.mitre.tactic")),
            "zrodlo_ip": _get(d, "data.srcip"),
            "uzytkownik": _get(d, "data.dstuser"),
            "kraj": _get(d, "GeoLocation.country_name"),
            "log": _get(d, "full_log") or "",
            "_raw": d,
        })
    cols = ["czas", "agent", "agent_id", "poziom", "kategoria", "regula_id", "opis", "grupy",
            "mitre_id", "mitre_technika", "mitre_taktyka", "zrodlo_ip", "uzytkownik", "kraj", "log", "_raw"]
    df = pd.DataFrame(rows, columns=cols)
    if not df.empty:
        df["czas"] = pd.to_datetime(df["czas"], format="ISO8601", utc=True).dt.tz_convert(LOCAL_TZ)
    df["kategoria"] = pd.Categorical(df["kategoria"], categories=SEVERITY_ORDER, ordered=True)
    return df


# --------------------------------------------------------------- agregacje

def timeline(df: pd.DataFrame, start: datetime, end: datetime) -> tuple[pd.DataFrame, str]:
    """Liczba alertów w przedziałach czasu z podziałem na kategorie poziomu."""
    span = end - start
    if span <= timedelta(hours=2):
        freq, label = "5min", "5 minut"
    elif span <= timedelta(days=1):
        freq, label = "1h", "1 godzina"
    elif span <= timedelta(days=7):
        freq, label = "6h", "6 godzin"
    else:
        freq, label = "1D", "1 dzień"
    if df.empty:
        return pd.DataFrame(columns=["przedzial", "kategoria", "liczba"]), label
    t = df.assign(przedzial=df["czas"].dt.floor(freq))
    out = (t.groupby(["przedzial", "kategoria"], observed=False).size()
             .rename("liczba").reset_index())
    return out, label


def top_counts(df: pd.DataFrame, column: str, n: int = 10) -> pd.DataFrame:
    s = df[column].dropna()
    s = s[s.astype(str) != ""]
    return s.value_counts().head(n).rename_axis(column).reset_index(name="liczba")


def top_rules(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["regula", "poziom", "liczba"])
    # Grupowanie po samym ID reguły: jedna reguła (np. SCA) może mieć wiele różnych opisów.
    g = (df.groupby("regula_id").agg(liczba=("poziom", "size"), poziom=("poziom", "max"),
                                     opis=("opis", lambda s: s.mode().iat[0] if not s.mode().empty else ""),
                                     warianty=("opis", "nunique"))
           .reset_index().sort_values("liczba", ascending=False).head(n))
    g["regula"] = g["regula_id"] + ": " + g["opis"].str.slice(0, 70)
    g.loc[g["warianty"] > 1, "regula"] = g["regula_id"] + ": " + g["opis"].str.slice(0, 55) + " (+ inne opisy)"
    return g[["regula", "poziom", "liczba"]]


def source_ips(df: pd.DataFrame, n: int = 15) -> pd.DataFrame:
    d = df.dropna(subset=["zrodlo_ip"])
    if d.empty:
        return pd.DataFrame(columns=["zrodlo_ip", "kraj", "liczba", "max_poziom", "ostatnio"])
    g = (d.groupby("zrodlo_ip").agg(kraj=("kraj", "first"), liczba=("poziom", "size"),
                                    max_poziom=("poziom", "max"), ostatnio=("czas", "max"))
           .reset_index().sort_values("liczba", ascending=False).head(n))
    return g


def ml_alerts(df: pd.DataFrame) -> pd.DataFrame:
    """Alerty z przyszłych reguł modelu ML (grupa reguł 'ml_detection')."""
    return df[df["grupy"].str.contains("ml_detection", na=False)]


# ----------------------------------------------------------- dane demo

def demo_alerts(start: datetime, end: datetime, seed: int = 7) -> list[dict]:
    """Syntetyczne alerty w formacie Wazuh - tylko do pracy bez dostępu do serwera.

    Adresy IP pochodzą z zakresów dokumentacyjnych (RFC 5737), nie są prawdziwe.
    """
    rnd = random.Random(seed)
    agents = [("000", "ip-172-31-3-2", "172.31.3.2"), ("001", "agent-ofiara", "172.31.35.192")]
    routine = [
        ("5501", 3, "PAM: Login session opened.", ["pam", "syslog", "authentication_success"], None),
        ("5502", 3, "PAM: Login session closed.", ["pam", "syslog"], None),
        ("5402", 3, "Successful sudo to ROOT executed.", ["syslog", "sudo"], ("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation")),
        ("550", 7, "Integrity checksum changed.", ["ossec", "syscheck", "syscheck_file"], ("T1565.001", "Stored Data Manipulation", "Impact")),
        ("554", 5, "File added to the system.", ["ossec", "syscheck", "syscheck_file"], None),
        ("19007", 7, "CIS Ubuntu Linux 24.04 LTS Benchmark: failed check.", ["sca"], None),
        ("2902", 7, "New dpkg (Debian Package) installed.", ["syslog", "dpkg", "config_changed"], None),
        ("5715", 3, "sshd: authentication success.", ["syslog", "sshd", "authentication_success"], ("T1078", "Valid Accounts", "Defense Evasion")),
    ]
    attackers = [("203.0.113.45", "Netherlands"), ("198.51.100.23", "Germany"), ("203.0.113.199", "United States")]
    span = (end - start).total_seconds()
    docs = []

    def mk(ts, agent, rule_id, level, desc, groups, mitre=None, srcip=None, country=None, user=None):
        d = {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
            "agent": {"id": agent[0], "name": agent[1], "ip": agent[2]},
            "rule": {"id": rule_id, "level": level, "description": desc, "groups": groups},
            "location": "journald",
            "full_log": f"{ts:%b %d %H:%M:%S} {agent[1]} {desc}",
        }
        if mitre:
            d["rule"]["mitre"] = {"id": [mitre[0]], "technique": [mitre[1]], "tactic": [mitre[2]]}
        if srcip:
            d["data"] = {"srcip": srcip}
            if user:
                d["data"]["dstuser"] = user
            if country:
                d["GeoLocation"] = {"country_name": country}
        return d

    for _ in range(int(max(40, span / 300))):
        ts = start + timedelta(seconds=rnd.uniform(0, span))
        r = rnd.choice(routine)
        docs.append(mk(ts, rnd.choice(agents), *r))

    for ip, country in attackers:
        burst = start + timedelta(seconds=rnd.uniform(0.1, 0.9) * span)
        for i in range(rnd.randint(8, 25)):
            ts = burst + timedelta(seconds=2 * i)
            user = rnd.choice(["hacker", "admin", "test", "oracle"])
            docs.append(mk(ts, agents[1], "5710", 5, "sshd: Attempt to login using a non-existent user",
                           ["syslog", "sshd", "authentication_failed", "invalid_login"],
                           ("T1110.001", "Password Guessing", "Credential Access"), ip, country, user))
            if i == 8:
                docs.append(mk(ts, agents[1], "5712", 10,
                               "sshd: brute force trying to get access to the system. Non existent user.",
                               ["syslog", "sshd", "authentication_failures"],
                               ("T1110", "Brute Force", "Credential Access"), ip, country, user))
    # przykładowe alerty z naszych reguł Sigma (100301, 100311)
    ts = start + timedelta(seconds=0.6 * span)
    docs.append(mk(ts, agents[1], "100301", 8,
                   "Sigma fc947f8e: nieudane logowania SSH na co najmniej 4 różne nieistniejące konta z 203.0.113.45",
                   ["sigma", "sshd", "sigma_fc947f8e", "authentication_failures"],
                   ("T1110", "Brute Force", "Credential Access"), "203.0.113.45", "Netherlands"))
    ts = start + timedelta(seconds=0.8 * span)
    docs.append(mk(ts, agents[1], "100311", 8,
                   "Sigma fab0ddf0: skanowanie portów, ponad 10 różnych zablokowanych portów z 198.51.100.23",
                   ["sigma", "firewall", "sigma_fab0ddf0", "recon"],
                   ("T1046", "Network Service Discovery", "Discovery"), "198.51.100.23", "Germany"))
    docs.sort(key=lambda d: d["timestamp"], reverse=True)
    return docs


def utc_range(hours: float) -> tuple[datetime, datetime]:
    end = datetime.now(timezone.utc)
    return end - timedelta(hours=hours), end
