"""Correlate the day's activity digest with open tickets and draft
time entries. Uses the planner model (Sonnet) -- this is the
reasoning-heavy step."""
from __future__ import annotations
import json
from datetime import date as date_cls
from typing import List, Optional
from pydantic import BaseModel, Field

from timescribe import appconfig, digest as digest_mod, drafts, prompts
from timescribe.llm import generate

SYSTEM_PROMPT = """You are a billing assistant for an MSP technician. You receive:
1. Today's activity digest: timestamped entries describing what the technician did.
2. Their open tickets: id, client, subject.

Your job: correlate activity to tickets and draft time entries.

Rules:
- TICKET MATCHING IS ABOUT THE PROBLEM, NOT THE CLIENT. Assign a ticket_id only when the activity shows work on the specific issue in that ticket's SUBJECT (same system, feature, error, request, or person). The client name appearing in the activity is NOT evidence by itself: a client has many tickets and most of a technician's work for a client is not on any open ticket. If the only link is the client name, set ticket_id null (quick time) and mention the client in the note -- the technician will assign it. Wrong tickets are far worse than unassigned ones.
- Every draft states its evidence: "ticket_number" (the ticket id appears in the activity), "subject_topic" (the activity clearly concerns the ticket's subject), or "client_only" (nothing beyond the client name). Anything client_only has NO ticket: put it in "unmatched", not in "drafts".
- EVERY STRETCH OF TIME APPEARS EXACTLY ONCE in your whole answer: either in "drafts" (it has a ticket_id) or in "unmatched" (it does not) -- never both, never twice, and never as both one long item and the shorter pieces that make it up. "drafts" is only for entries with a ticket_id.
- EVIDENCE MUST BE INSIDE THE ENTRY'S OWN TIME RANGE. Do not carry a ticket over from the previous entry or assume work "continued": if the activity during this entry's start-end shows a different client or project (for example a window or AI-chat titled for another client), it is NOT this ticket.
- match_reason: one sentence quoting the specific activity that ties to the ticket's subject. If you cannot write that sentence without just naming the client, there is no match.
- KEEP DIFFERENT CONTEXTS AS SEPARATE DRAFTS. Each digest entry is one task for one client; produce one draft (or unmatched item) per entry. Merge two entries into one draft ONLY when they are adjacent in time AND the same task on the same ticket. Never combine entries about different clients, projects or topics, and never write a note that strings unrelated work together with semicolons -- the technician can merge with one tap but cannot cleanly split.
- HOME profile exception (see BROWSER PROFILES): work seen in the technician's own-company profile that names a client belongs to that client; match it against that client's tickets, not internal ones.
- DRAFTS MUST NOT OVERLAP IN TIME. Each minute belongs to at most one draft; when activity interleaves between tickets, split at the boundaries rather than emitting a long entry that swallows a shorter concurrent one.
- The focused/active window outranks background browser tabs when deciding the ticket for a given stretch.
- Round times to the nearest 5 minutes. Minimum entry: 5 minutes (short single-topic entries are fine).
- The note should read like a professional time entry: what was done, for what system/feature, outcome if visible. Name systems by the KNOWN SYSTEMS legend -- a ticket seen on our HaloPSA is a HaloPSA ticket, not a Freshservice/other ticket, no matter what else the day was about. No "the user" phrasing -- write like a technician writes ("Configured integration runbook for asset sync; tested against dev environment").
- confidence: 0.9+ = the ticket number itself appears in the activity (URL, window title, email subject); 0.75-0.9 = the activity unmistakably concerns the ticket's subject; anything less = ticket_id null. Never give a client-only link more than 0.5.
- General/internal activity (email triage, team meetings, personal browsing, this app) -> unmatched with a short reason.
- Never invent tickets. Only use ticket_ids from the provided list."""


# Shared, prompt-independent backstop. Applied to every draft the model
# returns, whichever prompt produced it, so a prompt edit or a model that
# ignores the rules can't put client-only guesses on real tickets.
MIN_MATCH_CONFIDENCE = 0.75


def demote_weak_matches(items: List[dict], tmap: dict) -> int:
    """Clear ticket_id on drafts whose only link is the client name or whose
    confidence is below MIN_MATCH_CONFIDENCE. Keeps the client as a hint in
    `subject`. Returns the number demoted."""
    n = 0
    # Drop structurally invalid drafts (end <= start) and the model's
    # occasional "placeholder" filler for already-logged windows.
    bad = [it for it in items
           if (drafts._hm_to_min(it.get("start_time")) is None
               or drafts._hm_to_min(it.get("end_time")) is None
               or drafts._hm_to_min(it.get("end_time")) <= drafts._hm_to_min(it.get("start_time"))
               or "placeholder" in (it.get("note") or "").lower())]
    for it in bad:
        print(f"[inference] dropped invalid draft {it.get('start_time')}-{it.get('end_time')}: "
              f"{(it.get('note') or '')[:60]}")
        items.remove(it)
    for it in items:
        tid = it.get("ticket_id")
        if not tid:
            continue
        ev = (it.get("evidence") or "").strip().lower()
        conf = float(it.get("confidence") or 0)
        weak = ev == "client_only" or conf < MIN_MATCH_CONFIDENCE
        if not weak:
            continue
        t = tmap.get(tid)
        client = (t.client if t else "") or it.get("client") or ""
        why = "client-name only" if ev == "client_only" else f"low confidence {conf:.0%}"
        print(f"[inference] demoted #{tid} {it.get('start_time')}-{it.get('end_time')}: "
              f"{why}; reason={it.get('match_reason') or '-'}")
        it["ticket_id"] = None
        it["client"] = client
        it["subject"] = f"(unassigned — {why}" + (f"; client: {client}" if client else "") + ")"
        it["confidence"] = 0.0
        it["match_reason"] = (it.get("match_reason") or "") + f" [demoted: {why}]"
        n += 1
    return n


_EV_STOP = {"with", "from", "this", "that", "issue", "issues", "ticket", "tickets", "request",
            "project", "task", "user", "users", "need", "needs", "help", "please", "setup",
            "update", "updates", "support", "working", "work", "error", "access", "account",
            "email", "emails", "review", "meeting", "call", "general", "internal", "admin",
            "into", "have", "been", "will", "about", "your", "their", "tech", "technology",
            "technologies", "group", "services", "service", "solutions", "systems", "inc", "llc"}


def _ev_tokens(t) -> set:
    """Distinctive words that should show up in a window's activity if the
    work really was on this ticket: client name, subject keywords, ticket #."""
    import re as _re
    toks = set()
    for text in (getattr(t, "client", "") or "", getattr(t, "subject", "") or ""):
        for w in _re.findall(r"[a-z0-9]{4,}", text.lower()):
            if w not in _EV_STOP and not w.isdigit():
                toks.add(w)
    compact = _re.sub(r"[^a-z0-9]", "", (getattr(t, "client", "") or "").lower())
    if len(compact) >= 5:
        toks.add(compact)
    toks.add(str(getattr(t, "id", "")))
    return {x for x in toks if x}


def demote_unsupported(items: List[dict], tmap: dict, target) -> int:
    """Clear ticket_id on drafts whose OWN time window contains nothing that
    points at the ticket. The model sometimes carries a ticket over from the
    previous stretch of the day ('continued work on X') when the window
    itself shows a different client entirely; evidence has to be inside the
    entry's start-end range. Windows with no captured activity are left
    alone (nothing to judge by). Returns the number demoted."""
    import re as _re
    from datetime import datetime as _dtm, time as _tm, timedelta as _tdl
    from timescribe import activitywatch as _aw, history as _hist
    ticketed = [it for it in items if it.get("ticket_id") and tmap.get(it.get("ticket_id"))]
    if not ticketed:
        return 0
    day0 = _dtm.combine(target, _tm.min)
    try:
        cfg = appconfig.load()
        from timescribe import sources as _src
        wins = _src.windows(day0, _dtm.combine(target, _tm.max))
        visits = _src.visits(day0, _dtm.combine(target, _tm.max))
    except Exception as exc:
        print(f"[inference] evidence check skipped: {exc}")
        return 0

    def _naive(dt):
        return dt.astimezone().replace(tzinfo=None) if getattr(dt, "tzinfo", None) else dt

    n = 0
    for it in ticketed:
        s_, e_ = drafts._hm_to_min(it.get("start_time")), drafts._hm_to_min(it.get("end_time"))
        if s_ is None or e_ is None or e_ <= s_:
            continue
        ws, we = day0 + _tdl(minutes=s_), day0 + _tdl(minutes=e_)
        parts = []
        for w in wins:
            a = _naive(w["time"]); b = a + _tdl(seconds=w.get("duration_s") or 0)
            if b > ws and a < we:
                parts.append(f"{w.get('app','')} {w.get('title','')}")
        for v in visits:
            if ws <= _naive(v["time"]) <= we:
                parts.append(f"{v.get('profile','')} {v.get('domain','')} {v.get('title','')} {v.get('url','')}")
        text = " ".join(parts).lower()
        if not text.strip():
            continue
        compact = _re.sub(r"[^a-z0-9]", "", text)
        t = tmap[it["ticket_id"]]
        toks = _ev_tokens(t)
        if any((tok in text) or (len(tok) >= 5 and tok in compact) for tok in toks):
            continue
        print(f"[inference] demoted #{it['ticket_id']} {it.get('start_time')}-{it.get('end_time')}: "
              f"nothing in this window mentions {getattr(t, 'client', '')!r} / the ticket subject")
        it["ticket_id"] = None
        it["subject"] = f"(unassigned — activity in this window doesn't mention {getattr(t, 'client', '') or 'that ticket'})"
        it["client"] = ""
        it["confidence"] = 0.0
        it["match_reason"] = "[demoted: no evidence for that ticket inside this entry's time window]"
        n += 1
    return n


class Draft(BaseModel):
    ticket_id: Optional[int] = None
    start_time: str
    end_time: str
    note: str
    confidence: float = 0.0
    no_charge: bool = False
    activity_refs: List[str] = Field(default_factory=list)
    evidence: str = ""        # ticket_number | subject_topic | client_only
    match_reason: str = ""


class Unmatched(BaseModel):
    time_range: str
    summary: str
    reason: str = ""


class InferenceResponse(BaseModel):
    drafts: List[Draft] = Field(default_factory=list)
    unmatched: List[Unmatched] = Field(default_factory=list)


# --- Combined pass: raw signals -> digest entries + matched drafts, one call ---

COMBINED_SYSTEM_PROMPT = """You are a billing assistant for an MSP technician.
You receive a raw, timestamped activity feed (browser visits, application
focus events, AFK markers) AND the technician's open tickets. In ONE pass you
produce two things: a factual activity digest, and draft time entries that
correlate that activity to tickets.

DIGEST rules (entries):
- 24-hour times, chronological, non-overlapping. Start summaries with a
  past-tense verb (Reviewed, Configured, Emailed). Never "User..." or "I...".
- The browser [Profile] tag is authoritative for client attribution.
- Mine window titles for specifics (email subjects, meeting names, filenames,
  RDP host). AFK markers are hard boundaries; never span one; never log the
  AFK period itself. Skip noise (lock screens, login redirects, <30s blips).

DRAFT rules:
- TICKET MATCHING IS ABOUT THE PROBLEM, NOT THE CLIENT. Set ticket_id only
  when the feed shows work on the specific issue in that ticket's SUBJECT
  (same system, feature, error, request, or person). A client's name or
  profile appearing is NOT evidence by itself -- a client has many tickets
  and most work for a client is not on any open ticket. If the only link is
  the client, ticket_id null (quick time), name the client in the note, and
  let the technician assign it. A wrong ticket is far worse than none.
- Every draft states its evidence: "ticket_number" (the id appears in the
  feed), "subject_topic" (the feed clearly concerns the ticket's subject), or
  "client_only" (nothing beyond the client). client_only => no ticket: put
  it in "unmatched", not "drafts".
- EVERY STRETCH OF TIME APPEARS EXACTLY ONCE across "drafts" and "unmatched":
  "drafts" only for entries with a ticket_id, "unmatched" for everything
  else. Never list the same range in both, never twice, and never as both
  one long item and the shorter pieces that make it up.
  EVIDENCE MUST BE INSIDE THE DRAFT'S OWN TIME RANGE: never carry a ticket
  over from the previous stretch or assume work "continued" -- if the feed
  during this range shows a different client/project, it is not this ticket.
  match_reason: one sentence quoting the feed activity that ties to the
  ticket's SUBJECT; if that sentence would only name the client, no match.
- ONE DRAFT = ONE TASK FOR ONE CLIENT. Start a new digest entry AND a new draft every time the context switches (different client, project/system, ticket, or kind of work), even when the switches are quick and each piece is short. Merge only activity that is continuous and the same task on the same ticket. Never string unrelated work together with semicolons in a summary or note; the technician can merge with one tap but cannot cleanly split.
- HOME profile exception (see BROWSER PROFILES): activity in the technician's own-company profile that names a client -- especially one with its own profile -- is that client's work, not internal work.
- DRAFTS MUST NOT OVERLAP IN TIME. Each minute of the day belongs to at most
  one draft. When activity for two tickets interleaves, split the time at the
  boundaries -- never emit a long entry that swallows a shorter concurrent
  one. The sum of draft durations must not exceed the wall-clock day.
- The FOCUSED (active) window is what the user was actually doing at a given
  moment; weight it above background browser tabs when deciding the ticket
  for that minute.
- CALENDAR MEETINGS ARE CONTEXT, NOT GROUND TRUTH. The activity feed is the
  source of truth for what actually happened. Use a calendar entry only to:
  (a) confirm the digest covers that time window, and (b) SUGGEST a ticket
  for activity that the feed shows really occurred in that window. A meeting
  on the calendar does NOT prove the user attended or did that work.
  * Only create a ticket-matched draft for a meeting's window if the feed
    shows corroborating activity then -- a Teams window focused, related
    browser/app activity, or notes. If the feed shows the user was doing
    something ELSE during a scheduled meeting, follow the feed, not the
    calendar.
  * NEVER copy a meeting's subject or ticket into a draft note as if it were
    the work done. Write the note from the actual activity. Do not invent
    engagement, outcomes, or ticket work that the feed doesn't support.
  * A scheduled meeting with NO corroborating activity in the feed is not
    billable work -- omit it or leave it unmatched with reason "calendar
    only, no activity". Do not fabricate a draft from the calendar alone.
- Round to nearest 5 min. Minimum entry 5 min (short single-topic entries are fine). confidence: 0.9+ the ticket
  number itself appears in the feed; 0.75-0.9 the feed unmistakably concerns
  the ticket's subject; anything less, or calendar-only with no feed
  support -> ticket_id null. Never give a client-only link more than 0.5.
- General/internal activity (email triage, team meetings, this app) ->
  unmatched with a short reason. Never invent tickets; only use provided ids.
- Every draft's time range must correspond to entries in your digest."""


class CombinedResponse(BaseModel):
    entries: List[dict] = Field(default_factory=list)
    drafts: List[Draft] = Field(default_factory=list)
    unmatched: List[Unmatched] = Field(default_factory=list)


def _planner_model(cfg: dict) -> str:
    """The reasoning-tier model for the active provider (Sonnet for
    Anthropic, gpt-4o for OpenAI, org's configured planner for halo_org)."""
    provider = (cfg.get("llm_provider") or "anthropic").lower()
    if provider == "halo_org":
        provider = (cfg.get("org_ai_provider") or "openai").lower()
        return cfg.get("org_ai_model_planner",
                       "gpt-4o" if provider == "openai" else "claude-sonnet-4-6")
    if provider == "openai":
        return cfg.get("openai_model_planner", "gpt-4o")
    return cfg.get("anthropic_model_planner", "claude-sonnet-4-6")


COMBINED_SPLIT_LINES = 600     # activity lines above which a day is built in parts
COMBINED_PART_HOURS = 2


def _day_parts(since, until) -> list:
    """[(start, end)] windows of COMBINED_PART_HOURS on clock boundaries
    (08:00-10:00, 10:00-12:00, ...) covering since..until."""
    from datetime import timedelta as _td
    out = []
    lo = since
    edge = since.replace(minute=0, second=0, microsecond=0)
    edge -= _td(hours=edge.hour % COMBINED_PART_HOURS)
    while lo < until:
        edge += _td(hours=COMBINED_PART_HOURS)
        hi = min(edge, until)
        if hi > lo:
            out.append((lo, hi))
        lo = hi
    return out


def _split_feed(feed: str, since, until) -> list:
    """Cut the day's activity feed (already built, in time order) into
    2-hour parts: [(start, end, text)], skipping parts with no activity.
    Lines without a time of their own (the notes at the top) go on every part."""
    import re
    header, timed = [], []
    for line in feed.split("\n"):
        m = re.match(r"(\d{2}):(\d{2}) ", line) or re.match(r"-+ AFK: .*?\((\d{2}):(\d{2})-", line)
        if m:
            timed.append((int(m.group(1)) * 60 + int(m.group(2)), line))
        elif timed:
            timed.append((timed[-1][0], line))        # continuation of the previous line
        else:
            header.append(line)
    if not timed:
        return []
    first = since.replace(hour=timed[0][0] // 60, minute=0, second=0, microsecond=0)
    out = []
    for lo, hi in _day_parts(max(since, first), until):
        a = lo.hour * 60 + lo.minute
        b = hi.hour * 60 + hi.minute + (1 if hi.second else 0)     # 23:59:59 -> include 23:59
        lines = [ln for t, ln in timed if a <= t < b]
        if lines:
            out.append((lo, hi, "\n".join(header + lines)))
    return out


def _join_across_parts(items: list, cuts: list) -> list:
    """A task that runs across a part boundary comes back as two drafts (one
    ending at the cut, one starting at it). Join them when they are for the
    same ticket; different or missing tickets stay separate."""
    cuts = set(cuts)
    out = []
    for d in sorted(items, key=lambda x: (x.start_time or "", x.end_time or "")):
        prev = out[-1] if out else None
        if (prev is not None and d.ticket_id and prev.ticket_id == d.ticket_id
                and prev.end_time == d.start_time and d.start_time in cuts):
            prev.end_time = d.end_time
            a, b = (prev.note or "").strip(), (d.note or "").strip()
            if b and b.lower() not in a.lower():
                prev.note = f"{a.rstrip('.')}; {b[0].lower() + b[1:]}" if a else b
            prev.confidence = min(prev.confidence or 0, d.confidence or 0)
            for k in ("evidence", "match_reason"):
                if not getattr(prev, k, None) and getattr(d, k, None):
                    setattr(prev, k, getattr(d, k))
            refs = list(getattr(prev, "activity_refs", None) or []) + list(getattr(d, "activity_refs", None) or [])
            if hasattr(prev, "activity_refs"):
                prev.activity_refs = refs
            continue
        out.append(d)
    return out


def build_combined(adapter, target: Optional[date_cls] = None,
                   since=None, until=None, replace_drafts: bool = True) -> dict:
    """One LLM call: raw signal feed + open tickets -> digest entries AND
    ticket-matched drafts. Persists the digest and the drafts (replacing
    unposted drafts, preserving posted). Saves the double-send of feeding
    the digest back into a second model.

    Falls back to digest-only if Halo isn't connected (no tickets to match).
    """
    from datetime import datetime as _dtm, time as _tm
    target = target or date_cls.today()
    since = since or _dtm.combine(target, _tm.min)
    until = until or _dtm.combine(target, _tm.max)

    # Clamp to elapsed time: no digest entries or drafts for the future.
    now = _dtm.now()
    if until > now:
        until = now
    if since >= until:
        print("[combined] window is entirely in the future; nothing to do")
        return {"entries": [], "drafts": [], "unmatched": []}

    feed = digest_mod.build_signal_feed(since, until)
    if not feed.strip():
        print("[combined] no signals in window")
        return {"entries": [], "drafts": [], "unmatched": []}

    tickets = []
    if adapter is not None and adapter.is_authenticated():
        try:
            tickets = adapter.list_open_tickets()
        except Exception as exc:
            print(f"[combined] ticket fetch failed, digest-only: {exc}")

    # No tickets -> just run the normal digest (nothing to match against).
    if not tickets:
        entries = digest_mod.run_digest(target, since, until)
        return {"entries": entries, "drafts": [], "unmatched": [],
                "note": "no tickets; digest only"}

    cfg = appconfig.load()
    ticket_lines = [f"[#{t.id}] [{t.client}] {t.subject[:100]}" for t in tickets]

    # Calendar appointments from Halo -- authoritative attribution for
    # meeting time even when the meeting window was never focused.
    meeting_lines = []
    try:
        for m in adapter.get_day_meetings(since, until):
            tag = "Teams" if m["is_teams"] else ("online" if m["online"] else "meeting")
            tkt = f" ticket #{m['ticket_id']}" if m["ticket_id"] else ""
            cli = f" [{m['client']}]" if m["client"] else ""
            meeting_lines.append(
                f"{m['start']}-{m['end']} [{tag}]{cli}{tkt}: {m['subject']}")
    except Exception as exc:
        print(f"[combined] meeting fetch failed (continuing): {exc}")

    # Time that's already logged (posted through this app OR entered
    # directly on the Halo timesheet) must not be drafted again.
    ts_rows = []
    try:
        ts = adapter.get_day_timesheet(since, until)
        ts_rows = ts.get("rows", [])
    except Exception as exc:
        print(f"[combined] timesheet fetch failed (continuing): {exc}")
    covered = drafts.covered_windows(target, ts_rows)
    covered_lines = [f"{s // 60:02d}:{s % 60:02d}-{e // 60:02d}:{e % 60:02d}"
                     for s, e in covered]

    from timescribe import systems

    def _ask(lo, hi, part_feed):
        """One model call for the window lo..hi."""
        win_lo, win_hi = lo.strftime("%H:%M"), hi.strftime("%H:%M")
        user_prompt = (
            systems.legend_text() + "\n\n" + systems.profiles_text() + "\n\n"
            f"Date: {target.isoformat()} (window {win_lo}-{win_hi})\n\n"
            f"RAW ACTIVITY FEED:\n---\n{part_feed}\n---\n\n"
            + (f"CALENDAR CONTEXT ({len(meeting_lines)} scheduled meetings) -- "
               "hints for ensuring digest coverage and SUGGESTING a ticket only "
               "where the activity feed shows the work really happened; not proof "
               "of attendance or billable work on their own:\n"
               + "\n".join(meeting_lines) + "\n\n" if meeting_lines else "")
            + (f"TIME ALREADY LOGGED ({len(covered_lines)} windows) -- the "
               "technician has already entered time covering these ranges. "
               "Still produce digest entries for them, but do NOT produce any "
               "draft or unmatched item overlapping them:\n"
               + "\n".join(covered_lines) + "\n\n" if covered_lines else "")
            + f"OPEN TICKETS ({len(ticket_lines)}):\n" + "\n".join(ticket_lines)
            + f"\n\nAll time_ranges must fall within {win_lo}-{win_hi}. "
            "Produce the JSON described in the system prompt."
        )
        return generate(
            system_prompt=prompts.get("combined"), user_prompt=user_prompt,
            model=_planner_model(cfg),
            max_tokens=16000, schema=CombinedResponse)

    # A busy day does not fit in one answer. Past COMBINED_SPLIT_LINES of
    # activity, work through the day in 2-hour parts and join the results.
    parts = _split_feed(feed, since, until) if feed.count("\n") + 1 > COMBINED_SPLIT_LINES else []
    if len(parts) > 1:
        resp = CombinedResponse()
        done = 0
        for n, (lo, hi, part_feed) in enumerate(parts, 1):
            print(f"[combined] part {n}/{len(parts)}: {lo:%H:%M}-{hi:%H:%M} ({part_feed.count(chr(10)) + 1} lines)")
            r = _ask(lo, hi, part_feed)
            resp.entries.extend(r.entries)
            resp.drafts.extend(r.drafts)
            resp.unmatched.extend(r.unmatched)
            done += 1
        resp.drafts = _join_across_parts(resp.drafts, [hi.strftime("%H:%M") for _, hi, _ in parts[:-1]])
        print(f"[combined] built the day in {done} parts")
    else:
        resp = _ask(since, until, feed)

    # Persist the digest so the digest list + timeline still work.
    digest_mod.save_digest(target, resp.entries)

    existing = drafts.load(target)
    posted = [x for x in existing if x.get("status") == "posted"]

    tmap = {t.id: t for t in tickets}
    new_items = []
    for d in resp.drafts:
        t = tmap.get(d.ticket_id)
        new_items.append({**d.model_dump(),
                          "client": t.client if t else "?",
                          "subject": t.subject if t else "?",
                          "status": "draft"})
    demote_weak_matches(new_items, tmap)
    demote_unsupported(new_items, tmap, target)
    for u in resp.unmatched:
        tr = (u.time_range or "").split("-")
        if len(tr) != 2:
            continue
        new_items.append({
            "ticket_id": None, "start_time": tr[0].strip(),
            "end_time": tr[1].strip(), "note": u.summary, "confidence": 0.0,
            "activity_refs": [u.time_range], "client": "",
            "subject": f"(unmatched: {u.reason})" if u.reason else "(unmatched)",
            "status": "draft"})
    new_items = drafts.dedupe_overlaps(new_items)
    new_items = drafts.filter_ignored(target, new_items)

    if not replace_drafts:
        # Automatic passes are ADDITIVE: never modify or remove existing
        # drafts (you may be curating them). Only ADD drafts for windows not
        # already covered by an existing draft (any status) or by logged
        # time, so new activity through the day still produces drafts.
        occupied = list(covered) + drafts.ignored_windows(target)   # dismissed time stays dismissed
        for x in existing:
            s2 = drafts._hm_to_min(x.get("start_time"))
            e2 = drafts._hm_to_min(x.get("end_time"))
            if s2 is not None and e2 is not None and e2 > s2:
                occupied.append((s2, e2))
        additions = drafts.filter_covered(new_items, occupied)
        if additions:
            drafts.save(target, existing + additions)
        print(f"[combined] additive: {len(existing)} existing kept, "
              f"{len(additions)} added")
        return {"entries": resp.entries, "drafts": existing + additions,
                "unmatched": [u.model_dump() for u in resp.unmatched],
                "preserved_posted": len(posted)}

    # Explicit rebuild: replace unposted drafts (posted are kept).
    new_items = drafts.filter_covered(new_items, covered)   # hard backstop
    drafts.save(target, posted + new_items)
    print(f"[combined] {len(resp.entries)} digest entries, "
          f"{len(resp.drafts)} matched drafts, {len(resp.unmatched)} unmatched "
          f"({len(drafts.load_ignored(target))} ignored signatures active)")
    return {"entries": resp.entries, "drafts": new_items,
            "unmatched": [u.model_dump() for u in resp.unmatched],
            "preserved_posted": len(posted)}


def generate_drafts(adapter, target: Optional[date_cls] = None) -> dict:
    """Run inference for a day. Persists drafts (replacing any existing
    UNPOSTED drafts for that day; posted ones are preserved)."""
    target = target or date_cls.today()
    entries = digest_mod.load_digest(target)
    if not entries:
        return {"drafts": [], "unmatched": [],
                "error": "No digest for this day. Run the digest first."}

    # The activity log is the real source; Halo tickets are only the
    # matching context. If Halo is unreachable or has no open tickets, still
    # build the drafts -- just unticketed (quick time) for the user to assign
    # by hand -- rather than failing with nothing.
    tickets = []
    halo_note = ""
    try:
        tickets = adapter.list_open_tickets() or []
    except Exception as exc:
        halo_note = f"Halo unavailable ({str(exc)[:120]})"
        print(f"[inference] {halo_note}; building unticketed drafts")
    if not tickets and not halo_note:
        halo_note = "no open tickets to match against"

    ticket_lines = [f"[#{t.id}] [{t.client}] {t.subject[:100]}" for t in tickets]
    digest_lines = [f"{e['time_range']} — {e['summary']}" for e in entries]

    cfg = appconfig.load()
    from datetime import datetime as _dtm, time as _tm
    ts_rows = []
    try:
        ts = adapter.get_day_timesheet(_dtm.combine(target, _tm.min),
                                       _dtm.combine(target, _tm.max))
        ts_rows = ts.get("rows", [])
    except Exception as exc:
        print(f"[inference] timesheet fetch failed (continuing): {exc}")
    covered = drafts.covered_windows(target, ts_rows)
    covered_lines = [f"{s // 60:02d}:{s % 60:02d}-{e // 60:02d}:{e % 60:02d}"
                     for s, e in covered]

    from timescribe import systems
    user_prompt = (
        systems.legend_text() + "\n\n" + systems.profiles_text() + "\n\n"
        f"Date: {target.isoformat()}\n\n"
        f"ACTIVITY DIGEST ({len(digest_lines)} entries):\n"
        + "\n".join(digest_lines)
        + (f"\n\nTIME ALREADY LOGGED ({len(covered_lines)} windows) -- do "
           "NOT produce any draft or unmatched item overlapping these:\n"
           + "\n".join(covered_lines) if covered_lines else "")
        + (f"\n\nOPEN TICKETS ({len(ticket_lines)}):\n" + "\n".join(ticket_lines)
           if ticket_lines else
           "\n\nOPEN TICKETS: none available (" + halo_note + "). Put EVERY "
           "entry in \"unmatched\" with a factual summary; the user will assign "
           "tickets by hand. Do not invent ticket ids.")
        + "\n\nProduce the JSON described in the system prompt."
    )

    resp = generate(
        system_prompt=prompts.get("ticket_match"),
        user_prompt=user_prompt,
        model=_planner_model(cfg),
        max_tokens=16000,
    schema=InferenceResponse)

    # Build ticket lookup for display enrichment
    tmap = {t.id: t for t in tickets}
    new_items = []
    for d in resp.drafts:
        t = tmap.get(d.ticket_id)
        new_items.append({
            **d.model_dump(),
            "client": t.client if t else "?",
            "subject": t.subject if t else "?",
            "status": "draft",
        })
    demoted = demote_weak_matches(new_items, tmap)
    demoted += demote_unsupported(new_items, tmap, target)
    # Unmatched activity becomes pickable drafts with no ticket
    # (would post as Quick Time unless the user assigns a ticket id).
    for u in resp.unmatched:
        tr = (u.time_range or "").split("-")
        if len(tr) != 2:
            continue
        new_items.append({
            "ticket_id": None,
            "start_time": tr[0].strip(),
            "end_time": tr[1].strip(),
            "note": u.summary,
            "confidence": 0.0,
            "activity_refs": [u.time_range],
            "client": "",
            "subject": f"(unmatched: {u.reason})" if u.reason else "(unmatched)",
            "status": "draft",
        })

    # Preserve already-posted drafts, replace the rest
    existing = drafts.load(target)
    posted = [x for x in existing if x.get("status") == "posted"]
    proposed = len(new_items)
    for it in new_items:
        print(f"[inference] proposed {it.get('start_time')}-{it.get('end_time')} "
              f"#{it.get('ticket_id') or 'quick'}: {(it.get('note') or '')[:80]}")
    new_items = drafts.dedupe_overlaps(new_items)
    new_items = drafts.filter_ignored(target, new_items)
    skipped_ignored = proposed - len(new_items)
    before_cov = len(new_items)
    new_items = drafts.filter_covered(new_items, covered)   # hard backstop
    skipped_covered = before_cov - len(new_items)
    drafts.save(target, posted + new_items)
    print(f"[inference] {len(new_items)} drafts built "
          f"({len(resp.drafts)} matched, {len(resp.unmatched)} unmatched, "
          f"{skipped_covered} already logged, {skipped_ignored} ignored)"
          + (f" -- {halo_note}" if halo_note else ""))

    # Explain the outcome -- a bare "0 drafts" is indistinguishable from a
    # failure, when usually it just means the day is already on the timesheet.
    covered_min = sum(e - s for s, e in covered)
    digest_span = ""
    if entries:
        digest_span = f"{entries[0]['time_range'].split('-')[0].strip()}–" \
                      f"{entries[-1]['time_range'].split('-')[-1].strip()}"
    reasons = []
    if skipped_covered:
        reasons.append(f"{skipped_covered} skipped: already logged in Halo"
                       + (f" ({', '.join(covered_lines)})" if covered_lines else ""))
    if skipped_ignored:
        reasons.append(f"{skipped_ignored} skipped: previously ignored")
    if demoted:
        reasons.append(f"{demoted} left unassigned (client-name-only match)")
    if not new_items and not reasons and proposed == 0:
        reasons.append("the AI found nothing billable in the activity log"
                       + (f" ({digest_span})" if digest_span else ""))

    out = {
        "drafts": new_items,
        "unmatched": [u.model_dump() for u in resp.unmatched],
        "preserved_posted": len(posted),
        "proposed": proposed,
        "skipped_covered": skipped_covered,
        "skipped_ignored": skipped_ignored,
        "covered_minutes": covered_min,
        "covered_windows": covered_lines,
    }
    notes = []
    if reasons:
        notes.append("; ".join(reasons))
    if halo_note:
        notes.append(f"Built without ticket matching: {halo_note}. Assign tickets by hand.")
    if notes:
        out["note"] = " ".join(notes)
    return out


GAPFILL_SYSTEM_PROMPT = """You are a billing assistant for an MSP technician.
You are given, for one day:
- GAPS: time windows on the timesheet with NO logged time yet.
- ACTIVITY: a raw, timestamped feed of what actually happened (browser
  visits, app focus, AFK markers).
- AFK PERIODS: windows the person was away from the keyboard.
- ALREADY LOGGED: windows already on the timesheet (never overlap these).
- OPEN TICKETS and MEETINGS for attribution.

Produce draft time entries that FILL THE GAPS, and ONLY the gaps. Rules:
- BE FACTUAL. Base every entry strictly on the ACTIVITY feed for that
  window. Never invent work that the activity doesn't show.
- Every entry's time range must fall INSIDE a listed gap and must not
  overlap ALREADY LOGGED windows.
- If a gap (or part of one) is AFK / idle with no meaningful activity, emit
  an entry for it marked as away time: ticket_id null, no_charge true,
  note "AFK - away from keyboard (no activity captured)". Do not fabricate
  billable work for idle time.
- Set ticket_id only when the activity shows work on the specific issue in
  that ticket's SUBJECT. The client name or profile alone is NOT evidence --
  a client has many tickets and most work is on none of them. Client-only
  link => ticket_id null (quick time), name the client in the note. State
  evidence ("ticket_number" | "subject_topic" | "client_only") and a
  one-sentence match_reason quoting the activity that ties to the subject.
  Confidence below 0.75 => ticket_id null.
- Round to 5 minutes, minimum 10-minute entries, entries non-overlapping."""


def fill_timesheet_gaps(adapter, target: Optional[date_cls] = None) -> dict:
    """Look at the Halo timesheet, find uncovered windows within work hours,
    and propose factual draft entries from the day's activity to fill them
    (AFK gaps become explicit away-time entries). Appends to existing
    drafts; never replaces or touches posted entries."""
    from datetime import datetime as _dtm, time as _tm
    from timescribe import activitywatch as _aw
    target = target or date_cls.today()
    since = _dtm.combine(target, _tm.min)
    until = _dtm.combine(target, _tm.max)
    cfg = appconfig.load()

    def _m(hm):
        try:
            h, mm = map(int, (hm or "").split(":")); return h * 60 + mm
        except (ValueError, AttributeError):
            return None
    def _fmt(x):
        return f"{x // 60:02d}:{x % 60:02d}"

    ts_rows = []
    try:
        ts = adapter.get_day_timesheet(since, until)
        ts_rows = ts.get("rows", [])
    except Exception as exc:
        print(f"[gapfill] timesheet fetch failed: {exc}")

    covered = drafts.covered_windows(target, ts_rows)      # merged occupied windows
    ws = _m(cfg.get("work_start", "09:00")) or 540
    we = _m(cfg.get("work_end", "17:00")) or 1020
    # Gaps = [ws, we] minus covered windows.
    gaps, cur = [], ws
    for s, e in covered:
        s, e = max(s, ws), min(e, we)
        if s > cur:
            gaps.append((cur, min(s, we)))
        cur = max(cur, e)
    if cur < we:
        gaps.append((cur, we))
    gaps = [(s, e) for s, e in gaps if e - s >= 10]
    if not gaps:
        return {"drafts": [], "note": "No gaps in the timesheet for this day."}

    feed = digest_mod.build_signal_feed(since, until)
    from timescribe import sources as _src
    afk = _src.inactivity(since, until)
    afk_lines = [f"{a['start'].strftime('%H:%M')}-{a['end'].strftime('%H:%M')}"
                 for a in afk]
    tickets = []
    try:
        tickets = adapter.list_open_tickets()
    except Exception:
        pass
    meeting_lines = []
    try:
        for mt in adapter.get_day_meetings(since, until):
            tag = "Teams" if mt.get("is_teams") else "meeting"
            meeting_lines.append(f"{mt['start']}-{mt['end']} [{tag}] "
                                 f"{('#'+str(mt['ticket_id'])) if mt.get('ticket_id') else ''} "
                                 f"{mt.get('client','')}: {mt.get('subject','')}")
    except Exception:
        pass

    gap_lines = [f"{_fmt(s)}-{_fmt(e)}" for s, e in gaps]
    cov_lines = [f"{_fmt(s)}-{_fmt(e)}" for s, e in covered]
    ticket_lines = [f"[#{t.id}] [{t.client}] {t.subject[:100]}" for t in tickets]
    from timescribe import systems
    user_prompt = (
        systems.legend_text() + "\n\n" + systems.profiles_text() + "\n\n"
        f"Date: {target.isoformat()}\n\n"
        f"GAPS TO FILL ({len(gap_lines)}):\n" + "\n".join(gap_lines)
        + f"\n\nACTIVITY:\n---\n{feed}\n---\n"
        + (f"\nAFK PERIODS:\n" + "\n".join(afk_lines) if afk_lines else "")
        + (f"\n\nALREADY LOGGED (do not overlap):\n" + "\n".join(cov_lines) if cov_lines else "")
        + (f"\n\nMEETINGS:\n" + "\n".join(meeting_lines) if meeting_lines else "")
        + f"\n\nOPEN TICKETS ({len(ticket_lines)}):\n" + "\n".join(ticket_lines)
        + "\n\nProduce the JSON described in the system prompt."
    )

    resp = generate(system_prompt=prompts.get("gap_fill"), user_prompt=user_prompt,
                    model=_planner_model(cfg), max_tokens=6000,
                    schema=InferenceResponse)

    tmap = {t.id: t for t in tickets}
    new_items = []
    for d in resp.drafts:
        t = tmap.get(d.ticket_id) if d.ticket_id else None
        new_items.append({
            **d.model_dump(),
            "client": t.client if t else "",
            "subject": t.subject if t else ("(AFK)" if d.no_charge and not d.ticket_id
                                            else "(quick time)"),
            "status": "draft",
        })
    demote_weak_matches(new_items, tmap)
    demote_unsupported(new_items, tmap, target)
    # Backstops: only keep entries inside gaps, drop ignored, drop anything
    # overlapping already-logged windows.
    def _in_gap(it):
        s, e = _m(it.get("start_time")), _m(it.get("end_time"))
        if s is None or e is None or e <= s:
            return False
        mid = (s + e) / 2
        return any(gs <= mid < ge for gs, ge in gaps)
    new_items = [it for it in new_items if _in_gap(it)]
    new_items = drafts.dedupe_overlaps(new_items)
    new_items = drafts.filter_ignored(target, new_items)
    new_items = drafts.filter_covered(new_items, covered)

    # Append to existing (don't clobber current drafts); skip ones that
    # overlap an existing unposted draft's window.
    existing = drafts.load(target)
    def _clashes(it):
        s, e = _m(it["start_time"]), _m(it["end_time"])
        for x in existing:
            xs, xe = _m(x.get("start_time")), _m(x.get("end_time"))
            if xs is None or xe is None:
                continue
            if min(e, xe) - max(s, xs) > 0:
                return True
        return False
    added = [it for it in new_items if not _clashes(it)]
    drafts.save(target, existing + added)
    print(f"[gapfill] {len(gaps)} gaps -> proposed {len(resp.drafts)}, added {len(added)}")
    return {"drafts": added, "gaps": gap_lines, "added": len(added)}



# --- Single-entry summary: rewrite ONE draft's note from its own time window ---

SUMMARIZE_SYSTEM_PROMPT = """You write the note for ONE time entry for an MSP technician.
You are given the raw activity feed for exactly that entry's time window. You are not told which ticket it is logged against: describe what the activity actually shows, naming the client/project it points to.

Write a single professional time-entry note:
- 1-3 sentences, past tense, starting with a verb (Reviewed, Configured, Emailed, Built). Never "User ..." or "I ...".
- Describe the work that dominated the window (by focused time) and leave out brief unrelated glances.
- Window and AI-chat titles name the topic: a Claude/ChatGPT conversation or tab group titled "<Client> Development" means work for that client/project.
- Be specific: use names from window titles (email subjects, people, files, hosts, pages). Name systems by the KNOWN SYSTEMS legend; a ticket seen on our HaloPSA is a HaloPSA ticket.
- Be factual. Do not invent outcomes or work the feed doesn't show. If the feed is empty or shows nothing meaningful, say so plainly in a few words.
- Plain text only: no bullet points, no markdown, no quotes around the note, no preamble."""


def summarize_entry(adapter, target: date_cls, item: dict) -> str:
    """One LLM call: a fresh note for a single draft, from the activity in
    its own start-end window."""
    from datetime import datetime as _dtm
    from timescribe import systems
    try:
        st = _dtm.combine(target, _dtm.strptime(item["start_time"], "%H:%M").time())
        en = _dtm.combine(target, _dtm.strptime(item["end_time"], "%H:%M").time())
    except (KeyError, ValueError):
        raise ValueError("Set a start and end time first")
    if en <= st:
        raise ValueError("End time must be after the start time")
    feed = digest_mod.build_signal_feed(st, en)
    # Deliberately NOT told which ticket the entry is on: the note must say
    # what the activity shows, so a wrong ticket can't colour the summary.
    ticket = ""
    user_prompt = (
        systems.legend_text() + "\n\n" + systems.profiles_text() + "\n\n"
        + ticket
        + f"ENTRY WINDOW: {target.isoformat()} {item['start_time']}-{item['end_time']}\n"
        + f"ACTIVITY FEED:\n---\n{feed or '(no activity captured in this window)'}\n---\n\n"
        "Write the note."
    )
    text = generate(system_prompt=SUMMARIZE_SYSTEM_PROMPT, user_prompt=user_prompt,
                    model=_planner_model(appconfig.load()), max_tokens=400)
    return (text or "").strip().strip('"').strip()
