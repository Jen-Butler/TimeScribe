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
    try:
        raw = peers.request(p, "/api/peer/activity",
                            {"since": since.isoformat(timespec="seconds"),
                             "until": until.isoformat(timespec="seconds")})
    except Exception as exc:
        print(f"[sources] {p['name']} unavailable: {exc!r}")
        raw = None
    data = None
    if raw is not None:
        try:
            data = _validate(raw, p["name"], since, until)
        except Exception as exc:
            print(f"[sources] ignoring unreadable data from {p['name']}: {exc!r}")
    if len(_cache) > 40:
        _cache.clear()
    _cache[key] = (time.time(), data)
    return data


MAX_ROWS = 20000


def _when(v, lo: datetime, hi: datetime) -> Optional[datetime]:
    """A naive local time inside the requested window, else None."""
    t = datetime.fromisoformat(str(v))
    if t.tzinfo is not None:
        t = t.astimezone().replace(tzinfo=None)
    pad = timedelta(hours=1)
    return t if lo - pad <= t <= hi + pad else None


def _validate(raw: dict, name: str, since: datetime, until: datetime) -> dict:
    """A linked computer is a data source we don't control. Keep only the
    fields we use, as the types we expect: single-line bounded strings (so a
    title can't forge extra feed lines), numeric durations, in-window times."""
    c = peers._clean_text
    visits, wins, afk = [], [], []
    for v in list(raw.get("visits") or [])[:MAX_ROWS]:
        try:
            t = _when(v["time"], since, until)
            if t is None:
                continue
            url = c(v.get("url"), 2000)
            visits.append({"time": t, "url": url if url.lower().startswith(("http://", "https://")) else "",
                           "title": c(v.get("title"), 300), "domain": c(v.get("domain"), 200),
                           "profile": c(v.get("profile"), 80), "browser": c(v.get("browser"), 40),
                           "browser_key": c(v.get("browser_key"), 40),
                           "profile_folder": c(v.get("profile_folder"), 80), "computer": name})
        except (KeyError, ValueError, TypeError):
            continue
    for w in list(raw.get("windows") or [])[:MAX_ROWS]:
        try:
            t = _when(w["time"], since, until)
            dur = float(w.get("duration_s") or 0)
            if t is None or not (0 <= dur <= 86400):
                continue
            wins.append({"time": t, "duration_s": dur, "app": c(w.get("app"), 80),
                         "title": c(w.get("title"), 300), "computer": name})
        except (KeyError, ValueError, TypeError):
            continue
    for a in list(raw.get("afk") or [])[:MAX_ROWS]:
        try:
            s_, e_ = _when(a["start"], since, until), _when(a["end"], since, until)
            if s_ is not None and e_ is not None and e_ > s_:
                afk.append((s_, e_))
        except (KeyError, ValueError, TypeError):
            continue
    visits.sort(key=lambda x: x["time"])
    wins.sort(key=lambda x: x["time"])
    afk.sort()
    return {"name": name, "visits": visits, "windows": wins, "afk": afk}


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
