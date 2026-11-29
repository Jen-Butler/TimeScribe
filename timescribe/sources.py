"""Activity from every computer: this PC plus the ones it is linked to.

The digest, the matcher's evidence check and the activity view all read
through here, so a linked computer's browser visits, window focus and away
time land on the same day's timeline. With no linked computers every function
returns exactly what the local readers return.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta
from typing import List, Optional

from timescribe import activitywatch, appconfig, history, peers

IGNORE_PREFIXES = ("chrome-extension://", "edge-extension://",
                   "moz-extension://", "chrome://", "edge://", "about:")

_cache: dict = {}                    # (peer id, since, until) -> (ts, data)


def local_visits(since: datetime, until: datetime) -> List[dict]:
    cfg = appconfig.load()
    return history.read_enabled_history(
        since=since, until=until, ignore_prefixes=IGNORE_PREFIXES,
        enabled_map=cfg.get("browser_profiles", {}),
        exclude_profiles=cfg.get("exclude_profiles", []),
        edge_override=cfg.get("edge_user_data_dir") or None)


def local_payload(since: datetime, until: datetime) -> dict:
    """What a sharing PC hands to a linked computer (JSON-safe)."""
    try:
        visits = local_visits(since, until)
    except Exception as exc:
        print(f"[sources] history read failed: {exc}")
        visits = []
    wins = activitywatch.get_window_events(since, until)
    afk = activitywatch.get_afk_periods(since, until, min_minutes=1)
    iso = lambda d: d.isoformat(timespec="seconds")
    return {
        "name": peers.my_name(),
        "visits": [{**{k: v.get(k, "") for k in ("url", "title", "domain", "profile", "browser",
                                                 "browser_key", "profile_folder")},
                    "time": iso(v["time"])} for v in visits],
        "windows": [{"time": iso(w["time"]), "duration_s": w["duration_s"],
                     "app": w.get("app", ""), "title": w.get("title", "")} for w in wins],
        "afk": [{"start": iso(a["start"]), "end": iso(a["end"])} for a in afk],
    }


def _peer_data(p: dict, since: datetime, until: datetime) -> Optional[dict]:
    key = (p["id"], since.isoformat(timespec="minutes"), until.isoformat(timespec="minutes"))
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < 45:
        return hit[1]
    raw = peers.request(p, "/api/peer/activity",
                        {"since": since.isoformat(timespec="seconds"),
                         "until": until.isoformat(timespec="seconds")})
    data = None
    if raw is not None:
        f = datetime.fromisoformat
        try:
            data = {
                "name": p["name"],
                "visits": [{**v, "time": f(v["time"]), "computer": p["name"]} for v in raw.get("visits", [])],
                "windows": [{**w, "time": f(w["time"]), "computer": p["name"]} for w in raw.get("windows", [])],
                "afk": [(f(a["start"]), f(a["end"])) for a in raw.get("afk", [])],
            }
        except (KeyError, ValueError, TypeError) as exc:
            print(f"[sources] bad data from {p['name']}: {exc}")
    if len(_cache) > 40:
        _cache.clear()
    _cache[key] = (time.time(), data)
    return data


def _remote(since: datetime, until: datetime) -> List[dict]:
    return [d for d in (_peer_data(p, since, until) for p in peers.linked()) if d]


def multi() -> bool:
    return bool(peers.linked())


def visits(since: datetime, until: datetime, local: Optional[List[dict]] = None) -> List[dict]:
    out = list(local if local is not None else local_visits(since, until))
    if not multi():
        return out
    me = peers.my_name()
    for v in out:
        v.setdefault("computer", me)
    # Browser sync copies history between PCs: keep one copy of a visit.
    seen = {(v.get("url"), v["time"].replace(microsecond=0)) for v in out}
    for d in _remote(since, until):
        for v in d["visits"]:
            k = (v.get("url"), v["time"].replace(microsecond=0))
            if k not in seen:
                seen.add(k)
                out.append(v)
    out.sort(key=lambda x: x["time"])
    return out


def windows(since: datetime, until: datetime) -> List[dict]:
    out = activitywatch.get_window_events(since, until)
    if not multi():
        return out
    me = peers.my_name()
    for w in out:
        w.setdefault("computer", me)
    for d in _remote(since, until):
        out.extend(d["windows"])
    out.sort(key=lambda x: x["time"])
    return out


def _inactive(wins: List[dict], afk: list, since: datetime, until: datetime, min_minutes: int) -> list:
    """One computer's inactive spans INCLUDING before its first and after its
    last activity (a PC that is off is inactive the whole time)."""
    spans = [(s, e) for s, e in afk if (e - s).total_seconds() >= min_minutes * 60]
    cur = since
    for w in wins:
        if (w["time"] - cur).total_seconds() >= min_minutes * 60:
            spans.append((cur, w["time"]))
        cur = max(cur, w["time"] + timedelta(seconds=w["duration_s"]))
    if (until - cur).total_seconds() >= min_minutes * 60:
        spans.append((cur, until))
    spans.sort()
    merged: list = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return merged


def _intersect(a: list, b: list) -> list:
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        s, e = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if s < e:
            out.append([s, e])
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def inactivity(since: datetime, until: Optional[datetime] = None, min_minutes: int = 5) -> List[dict]:
    """Away periods. With linked computers: away only while away from ALL of
    them (working on the laptop is not a break on the desktop)."""
    until = until or datetime.now()
    remote = _remote(since, until) if multi() else []
    if not remote:
        return activitywatch.get_inactivity_periods(since, until, min_minutes=min_minutes)
    local_afk = [(a["start"], a["end"]) for a in
                 activitywatch.get_afk_periods(since, until, min_minutes=1)]
    acc = _inactive(activitywatch.get_window_events(since, until), local_afk, since, until, min_minutes)
    for d in remote:
        local_w = [w for w in d["windows"]]
        acc = _intersect(acc, _inactive(local_w, d["afk"], since, until, min_minutes))
    edge = timedelta(seconds=90)
    out = []
    for s, e in acc:
        # Before anything started / after everything stopped is not a break.
        if s - since < edge or until - e < edge:
            continue
        mins = (e - s).total_seconds() / 60
        if mins >= min_minutes:
            out.append({"start": s, "end": e, "minutes": round(mins)})
    return out
