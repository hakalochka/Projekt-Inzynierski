import argparse
import base64
import json
import os
import ssl
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd


BASE = Path(os.environ.get("ML_DETECTOR_HOME", "/opt/ml-detector"))

BUNDLE_PATH = BASE / "detector_bundle.joblib"
STATE_PATH = BASE / "state.json"
OUTPUT_LOG = Path(os.environ.get("ML_DETECTOR_LOG", "/var/log/ml-detector/ml_alerts.json"))

INDEXER_URL = os.environ.get("INDEXER_URL", "https://127.0.0.1:9200")
INDEXER_USER = os.environ.get("INDEXER_USER", "admin")
INDEXER_PASSWORD = os.environ.get("INDEXER_PASSWORD", "")
INDEXER_CA = os.environ.get("INDEXER_CA", "/etc/wazuh-indexer/certs/root-ca.pem")
INDEX_PATTERN = "wazuh-alerts-4.x-*"

LAG = pd.Timedelta("90s")           
MAX_CATCH_UP = 10                  
ML_GROUP = "ml_detection"           

SOURCE_FIELDS = [
    "timestamp", "rule.level", "rule.id", "rule.groups", "rule.mitre.tactic",
    "agent.ip", "predecoder.hostname", "data.srcip", "data.src_ip",
]


#wazuh
def _request(method, path, body=None):
    url = INDEXER_URL.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    token = base64.b64encode(f"{INDEXER_USER}:{INDEXER_PASSWORD}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    ctx = ssl.create_default_context(cafile=INDEXER_CA) if Path(INDEXER_CA).exists() else ssl.create_default_context()
    with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
        return json.loads(resp.read())


def _time_query(start, end):
    return {"bool": {
        "filter": [{"range": {"timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}],
        "must_not": [{"term": {"rule.groups": ML_GROUP}}],
    }}


def indexer_alerts(start, end):
    body = {"size": 5000, "_source": SOURCE_FIELDS, "query": _time_query(start, end)}
    res = _request("POST", f"/{INDEX_PATTERN}/_search?scroll=2m", body)
    scroll_id = res.get("_scroll_id")
    docs = [h["_source"] for h in res["hits"]["hits"]]
    try:
        while res["hits"]["hits"]:
            res = _request("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": scroll_id})
            scroll_id = res.get("_scroll_id", scroll_id)
            docs.extend(h["_source"] for h in res["hits"]["hits"])
    finally:
        if scroll_id:
            try:
                _request("DELETE", "/_search/scroll", {"scroll_id": scroll_id})
            except Exception:
                pass
    return docs


def indexer_rule_counts(start, end):
    body = {
        "size": 0,
        "query": _time_query(start, end),
        "aggs": {"rules": {"terms": {"field": "rule.id", "size": 10000}}},
    }
    res = _request("POST", f"/{INDEX_PATTERN}/_search", body)
    return Counter({b["key"]: b["doc_count"] for b in res["aggregations"]["rules"]["buckets"]})


#tryb testowy
class FileSource:
    def __init__(self, path):
        self.docs, ts = [], []
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    a = json.loads(line)
                    if ML_GROUP in a.get("rule", {}).get("groups", []):
                        continue
                    self.docs.append(a)
                    ts.append(a.get("@timestamp") or a.get("timestamp"))
        self.ts = pd.Series(pd.to_datetime(ts, utc=True, format="ISO8601"))

    def alerts(self, start, end):
        m = (self.ts >= start) & (self.ts < end)
        return [self.docs[i] for i in self.ts.index[m]]

    def rule_counts(self, start, end):
        return Counter(str(a.get("rule", {}).get("id", "")) for a in self.alerts(start, end))


#cechy
def parse_alert(a):
    r = a.get("rule", {})
    d = a.get("data") or {}
    mitre = r.get("mitre") or {}
    return {
        "ts": a.get("@timestamp") or a.get("timestamp"),
        "level": r.get("level", 0),
        "rule_id": str(r.get("id", "")),
        "groups": "|".join(r.get("groups", [])),
        "tactics": "|".join(mitre.get("tactic", [])),
        "agent_ip": (a.get("agent") or {}).get("ip", ""),
        "host": (a.get("predecoder") or {}).get("hostname", ""),
        "srcip": d.get("srcip") or d.get("src_ip") or "",
    }


def add_rare(alerts, cfg, older_counts):
    alerts = alerts.sort_values("ts").reset_index(drop=True)
    alerts["_one"] = 1
    hist = (alerts.groupby("rule_id", group_keys=False)
            .apply(lambda g: g.rolling(cfg["rare_history"], on="ts")["_one"].sum() - 1, include_groups=False))
    alerts["rule_hist"] = hist.reindex(alerts.index) + alerts["rule_id"].map(older_counts).fillna(0)
    alerts["rare"] = (alerts["rule_hist"] < cfg["rare_max"]).astype(int)
    return alerts.drop(columns="_one")


def window_features(df, cfg, start, end):
    window = cfg["window"]
    top_groups, top_tactics = cfg["top_groups"], cfg["top_tactics"]
    full = pd.date_range(start, end, freq=window)
    base_cols = ["n_alerts", "level_mean", "level_max", "n_level_ge7", "n_level_ge10", "n_rules", "n_srcip",
                 "n_hosts", "n_agents", "n_mitre", "n_rare", "n_rare_rules"]

    if df.empty:
        feats = pd.DataFrame(0.0, index=full,
                             columns=base_cols + [f"grp_{g}" for g in top_groups] + [f"tac_{t}" for t in top_tactics])
        seen = pd.Series([set()] * len(full), index=full)
    else:
        df = df.sort_values("ts").copy()
        df["win"] = df["ts"].dt.floor(window)
        g = df.groupby("win")
        feats = pd.DataFrame({
            "n_alerts": g.size(),
            "level_mean": g["level"].mean(),
            "level_max": g["level"].max(),
            "n_level_ge7": g["level"].apply(lambda x: (x >= 7).sum()),
            "n_level_ge10": g["level"].apply(lambda x: (x >= 10).sum()),
            "n_rules": g["rule_id"].nunique(),
            "n_srcip": g["srcip"].apply(lambda x: x[x != ""].nunique()),
            "n_hosts": g["host"].apply(lambda x: x[x != ""].nunique()),
            "n_agents": g["agent_ip"].nunique(),
            "n_mitre": g["tactics"].apply(lambda x: (x != "").sum()),
            "n_rare": g["rare"].sum(),
            "n_rare_rules": g.apply(lambda x: x.loc[x["rare"] == 1, "rule_id"].nunique(), include_groups=False),
        })
        for grp in top_groups:
            col = df["groups"].str.split("|").apply(lambda gs, grp=grp: grp in gs)
            feats[f"grp_{grp}"] = col.groupby(df["win"]).sum()
        for tac in top_tactics:
            col = df["tactics"].str.contains(tac, regex=False)
            feats[f"tac_{tac}"] = col.groupby(df["win"]).sum()
        feats = feats.reindex(full, fill_value=0)
        seen = df.groupby("win")["rule_id"].apply(set).reindex(full)


    rel_cols = ["n_alerts", "n_level_ge7", "n_rules", "n_srcip", "n_mitre"] + [f"grp_{g}" for g in top_groups]
    for c in rel_cols:
        base = feats[c].shift(1).rolling(cfg["baseline_windows"], min_periods=5).median().fillna(0)
        feats[f"{c}_rel"] = (feats[c] + 1) / (base + 1)

    #reguły w oknie ktore nie wystąpiły w ostatniej godzinie
    new_rules, history = [], []
    for s in seen:
        s = s if isinstance(s, set) else set()
        recent = set().union(*history[-cfg["baseline_windows"]:]) if history else set()
        new_rules.append(len(s - recent))
        history.append(s)
    feats["n_new_rules"] = new_rules
    return feats


#detekcja
def detect(windows, source, bundle):
    """Zwraca listę zdarzeń (słowników) dla podanych okien."""
    cfg = bundle
    win = pd.Timedelta(cfg["window"])

    #godzina historii i okna do oceny
    recent_start = windows[0] - win * cfg["baseline_windows"] - win
    recent_end = windows[-1] + win
    docs = source.alerts(recent_start, recent_end)

    #24h 
    older_counts = source.rule_counts(windows[0] - pd.Timedelta(cfg["rare_history"]), recent_start)

    alerts = pd.DataFrame([parse_alert(a) for a in docs],
                          columns=["ts", "level", "rule_id", "groups", "tactics", "agent_ip", "host", "srcip"])
    if not alerts.empty:
        alerts["ts"] = pd.to_datetime(alerts["ts"], utc=True, format="ISO8601")
        alerts["level"] = alerts["level"].astype(int)
        alerts = add_rare(alerts, cfg, older_counts)

    feats = window_features(alerts, cfg, recent_start.floor(cfg["window"]), windows[-1])
    feats = feats.reindex(columns=cfg["features"], fill_value=0).loc[windows]

    X = pd.DataFrame(cfg["scaler"].transform(feats), columns=cfg["features"], index=feats.index)
    rf_score = cfg["rf"].predict_proba(X)[:, 1]
    iso_score = -cfg["iso"].score_samples(X)
    iso_alarm = cfg["iso"].predict(X) == -1

    events = []
    for i, w in enumerate(windows):
        in_win = alerts[(alerts["ts"] >= w) & (alerts["ts"] < w + win)] if not alerts.empty else alerts
        events.append({
            "ml_detector": {
                "model": "ait_ads_random_forest",
                "window_start": w.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rf_score": round(float(rf_score[i]), 4),
                "rf_alarm": int(rf_score[i] >= cfg["threshold"]),
                "iso_score": round(float(iso_score[i]), 4),
                "iso_alarm": int(iso_alarm[i]),
                "n_alerts": int(feats["n_alerts"].iloc[i]),
                "level_max": int(feats["level_max"].iloc[i]),
                "n_rules": int(feats["n_rules"].iloc[i]),
                "top_rules": ",".join(in_win["rule_id"].value_counts().head(5).index) if len(in_win) else "",
                "agents": ",".join(sorted(set(in_win["agent_ip"]) - {""})) if len(in_win) else "",
            }
        })
    return events


class IndexerSource:
    alerts = staticmethod(indexer_alerts)
    rule_counts = staticmethod(indexer_rule_counts)


def windows_to_process(now, last_done, window):
    newest = (now - LAG).floor(window) - pd.Timedelta(window)
    if last_done is None:
        return [newest]
    first = last_done + pd.Timedelta(window)
    wins = list(pd.date_range(first, newest, freq=window))
    return wins[-MAX_CATCH_UP:]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--from-file", help="test: alerty z pliku JSON Lines zamiast z Wazuh Indexer")
    p.add_argument("--at", help="test: ocena jednego okna, np. '2026-12-15 16:58' (czas UTC)")
    p.add_argument("--stdout", action="store_true", help="test: wypisz wynik zamiast zapisywać do logu")
    p.add_argument("--bundle", default=str(BUNDLE_PATH))
    args = p.parse_args()

    bundle = joblib.load(args.bundle)
    window = bundle["window"]

    if args.at:
        windows = [pd.Timestamp(args.at, tz="UTC").floor(window)]
    else:
        now = pd.Timestamp(datetime.now(timezone.utc))
        last_done = None
        if STATE_PATH.exists():
            last_done = pd.Timestamp(json.loads(STATE_PATH.read_text())["last_window"])
        windows = windows_to_process(now, last_done, window)
    if not windows:
        return

    source = FileSource(args.from_file) if args.from_file else IndexerSource()
    events = detect(windows, source, bundle)

    if args.stdout:
        for e in events:
            print(json.dumps(e, ensure_ascii=False))
        return

    OUTPUT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_LOG, "a", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")

    STATE_PATH.write_text(json.dumps({"last_window": windows[-1].isoformat()}))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"{datetime.now(timezone.utc).isoformat()} ml_detector error: {exc}", file=sys.stderr)
        sys.exit(1)
