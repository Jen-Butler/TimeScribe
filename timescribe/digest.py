"""Merge browser history + ActivityWatch signals and produce a timestamped
activity digest via Claude. Results stored per-day in the app data dir."""
from __future__ import annotations
import json
from datetime import date as date_cls, datetime, time as time_cls, timedelta
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field

from platformdirs import user_data_dir
from timescribe import appconfig, history, activitywatch, prompts
from timescribe.llm import generate

APP_NAME = "timescribe"

SYSTEM_PROMPT = """You are a personal activity logger for an MSP technician. You receive a merged, timestamped feed of:
- Browser visits: `HH:MM [Profile | domain] {System} Title` -- the {System} tag (from the KNOWN SYSTEMS legend) says what product that site is; use it when naming where work happened
- Application focus events: `HH:MM [APP appname] {System; AW:Category} Window title (Nm focused)` -- same optional tag
- AFK markers: `----- AFK: N minutes -----`

Produce concise, factual activity entries.

Rules:
- 24-hour times. Entries chronological, non-overlapping.
- Start summaries with a past-tense verb (Reviewed, Configured, Emailed, Built). Never "User ..." or "I ...".
- The [Profile] tag on browser visits is authoritative for client attribution WHEN IT IS A CLIENT PROFILE. Name the client when identifiable ("Configured integration runbooks for Contoso on HaloPSA").
- HOME profile exception (see BROWSER PROFILES in the prompt): the technician's own-company profile is where general work happens, so a visit there is NOT evidence the work was internal. If the page, URL, title or ticket seen in the HOME profile names a client -- especially one that has its own profile in the list -- attribute that activity to THAT CLIENT, exactly as if it had happened in the client's profile. Only call work internal/own-company when nothing identifies a client.
- App events reveal non-browser work: Outlook = email, Teams = meetings/chat, Code/VS Code = development, terminal apps = ops work. Merge app + browser signals into one narrative when they're clearly the same task.
- MINE WINDOW TITLES FOR SPECIFICS. Titles usually carry the real content:
  * Outlook: "RE: Server outage - Contoso - Message (HTML)" -> the email subject AND likely client. Say "Emailed about the Contoso server outage", not "worked in Outlook".
  * Teams: "Maria Lopez | Chat | Teams" or a meeting name -> who/what. Name the person or meeting.
  * Word/Excel/PDF: the document filename is the deliverable -> "Edited 'Contoso-SOW-v3.docx'".
  * VS Code/editors: "workflow.py - rewst-integration" -> file and project.
  * AI assistants (Claude, ChatGPT) and browser tab groups: the conversation/tab title names the project -> "GrowGelt Development - Claude" is work for GrowGelt, even in the HOME profile.
  * If several titles for one app share a client name or topic, that client/topic IS the activity -- name it.
- Only fall back to the generic app name when titles are truly uninformative (e.g. "Inbox - Outlook" with nothing else).
- AFK markers are hard boundaries -- never span an entry across one, and never log the AFK period itself.
- ONE ENTRY = ONE TASK FOR ONE CLIENT. Start a NEW entry every time the context switches: a different client, a different project/system, a different ticket, or a different kind of work (e.g. client configuration -> local development -> chat about something else -> community/Discord). Do this even when the switches are quick and the pieces are only a few minutes each -- many short, single-topic entries are correct; the technician merges related ones with one tap, but cannot cleanly pull apart a mixed one.
- NEVER write a summary that strings unrelated things together with semicolons ("configured X; tested Y; chatted with Z; checked Discord"). If you are about to join clauses about different clients/projects/topics, those are separate entries. Semicolons are only for steps of the SAME task.
- If the technician returns to an earlier task after doing something else, that is a new entry for the later stretch (entries stay chronological and non-overlapping) -- do not fold the detour into it.
- Brief incidental glances (<1 min) inside a task are noise: drop them rather than creating an entry or mentioning them.
- Only group activity that is continuous AND the same task.
- NEVER invent activities or produce generic filler ("Worked on project X"). If signals are unclear: "Browsed unidentified pages on <domain>."
- Skip noise: lock screens, login redirects, task switcher blips (<30s focus).
- Every time_range MUST fall within the window stated in the prompt."""


class Entry(BaseModel):
    time_range: str
    summary: str


class EntriesResponse(BaseModel):
    entries: List[Entry] = Field(default_factory=list)


def data_dir() -> Path:
    p = Path(user_data_dir(APP_NAME)) / "digests"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _digest_path(d: date_cls) -> Path:
    return data_dir() / f"{d.isoformat()}.json"


def load_digest(d: date_cls) -> List[dict]:
    p = _digest_path(d)
    if not p.exists():
        return []
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []


def save_digest(d: date_cls, entries: List[dict]) -> None:
    _digest_path(d).write_text(json.dumps(entries, indent=2), encoding="utf-8")


def delete_digest(d: date_cls) -> bool:
    """Purge the stored digest for a day. Returns True if one existed."""
    p = _digest_path(d)
    if p.exists():
        p.unlink()
        print(f"[digest] purged stored digest for {d}")
        return True
    return False


def build_signal_feed(since: datetime, until: datetime) -> str:
    """Merge browser + AW into one chronological text feed for the LLM."""
    cfg = appconfig.load()
    from timescribe import sources
    visits = sources.visits(since, until)
    windows = sources.windows(since, until)
    afk = sources.inactivity(since, until)
    # Same noise floor the activity view uses, so the AI sees exactly what
    # the technician sees when they review a block.
    min_focus = int(cfg.get("min_focus_seconds", 10) or 0)

    from timescribe import systems
    lines = []  # (sort_time, text)
    for v in visits:
        t = v["time"]
        tag = systems.tags_for(domain=v.get("domain"), title=v.get("title"), url=v.get("url"))
        pc = f" @{v['computer']}" if v.get("computer") else ""
        lines.append((t, f"{t:%H:%M} [{v['profile']} | {v['domain']}{pc}]{tag} {v['title'][:120]}"))
    for w in windows:
        if w["duration_s"] < min_focus:
            continue
        t = w["time"]
        mins = round(w["duration_s"] / 60, 1)
        tag = systems.tags_for(app=w.get("app"), title=w.get("title"))
        pc = f" @{w['computer']}" if w.get("computer") else ""
        lines.append((t, f"{t:%H:%M} [APP {w['app']}{pc}]{tag} {w['title'][:120]} ({mins}m focused)"))
    for a in afk:
        lines.append((a["start"], f"----- AFK: {a['minutes']} minutes ({a['start']:%H:%M}-{a['end']:%H:%M}) -----"))

    lines.sort(key=lambda x: x[0])
    feed = "\n".join(text for _, text in lines)
    if sources.multi() and feed:
        feed = ("NOTE: '@Name' in a tag is which of the technician's computers the line came from. "
                "It is the same person; treat every computer as one timeline, and when two computers "
                "show activity at the same minute, the one with browser visits or changing window "
                "titles is where they were working.\n" + feed)
    print(f"[digest] {len(visits)} visits, {len(windows)} window events, "
          f"{len(afk)} AFK periods -> {len(lines)} feed lines")
    return feed


def run_digest(target: Optional[date_cls] = None,
               since: Optional[datetime] = None,
               until: Optional[datetime] = None) -> List[dict]:
    """Run a digest. Default: full target day (today). Returns entries and
    persists them (replacing that day's stored digest for full-day runs)."""
    target = target or date_cls.today()
    full_day = since is None and until is None
    if full_day:
        since = datetime.combine(target, time_cls.min)
        until = datetime.combine(target, time_cls.max)

    # Never digest time that hasn't happened yet -- future windows would
    # only produce speculative entries (e.g. calendar meetings that may
    # not actually occur).
    now = datetime.now()
    if until > now:
        until = now
    if since >= until:
        print("[digest] window is entirely in the future; nothing to do")
        return []

    feed = build_signal_feed(since, until)
    if not feed.strip():
        print("[digest] no signals in window")
        return []

    win_lo = since.strftime("%H:%M")
    win_hi = until.strftime("%H:%M")
    from timescribe import systems
    user_prompt = (
        systems.legend_text() + "\n\n" + systems.profiles_text() + "\n\n"
        f"Activity feed for {target.isoformat()} ({win_lo}-{win_hi}):\n"
        f"---\n{feed}\n---\n\n"
        f"WINDOW: all time_ranges must be within {win_lo}-{win_hi}.\n"
        "Produce the JSON described in the system prompt."
    )

    resp = generate(system_prompt=prompts.get("digest"), user_prompt=user_prompt,
                    schema=EntriesResponse, max_tokens=16000)
    entries = [e.model_dump() for e in resp.entries]

    if full_day:
        save_digest(target, entries)
    else:
        existing = load_digest(target)
        existing.extend(entries)
        existing.sort(key=lambda e: e.get("time_range", ""))
        save_digest(target, existing)
    print(f"[digest] {len(entries)} entries written for {target}")
    return entries
