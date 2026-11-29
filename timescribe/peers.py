"""Linked computers: read another TimeScribe PC's activity over the LAN.

Two roles, independent of each other (a PC can do both):

  SHARING  -- this PC lets linked computers read its raw activity (browser
              visits, window focus, away periods, screenshots). Read-only:
              a linked computer can never see drafts, settings or secrets,
              and cannot post anything. Served on the same LAN listener the
              phone uses, under /api/peer/*, authorised by a per-computer
              key sent in the X-TS-Peer header (only its SHA-256 is stored).

  READING  -- this PC pulls activity from the computers it is linked to and
              merges it into its own day (see sources.py). Digest, drafts
              and Halo posting stay on the reading PC.

Linking: the sharing PC shows its address and a one-time code (10 minutes);
the reading PC is given both and exchanges the code for a key.
"""
from __future__ import annotations

import hashlib
import secrets
import socket
import threading
import time
from datetime import datetime
from typing import Optional

import httpx

from timescribe import appconfig

HEADER = "x-ts-peer"
PAIR_TTL_S = 600

_lock = threading.Lock()
_pending: dict = {}                 # code -> expiry
_last_seen_write: dict = {}
_status: dict = {}                  # linked id -> {"online": bool, "error": str, "at": ts}
_down_until: dict = {}              # linked id -> ts (skip an unreachable PC briefly)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def my_name() -> str:
    cfg = appconfig.load()
    return (cfg.get("computer_name") or socket.gethostname() or "This PC").strip()[:60]


# ---------- sharing side ----------

def sharing_enabled() -> bool:
    return bool(appconfig.load().get("peer_sharing_enabled", False))


def new_code() -> dict:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(8))
    with _lock:
        for c, e in list(_pending.items()):
            if e < time.time():
                _pending.pop(c, None)
        _pending[code] = time.time() + PAIR_TTL_S
    return {"code": code, "expires_in": PAIR_TTL_S}


def cancel_pending() -> None:
    with _lock:
        _pending.clear()


def redeem_code(code: str, name: str) -> Optional[dict]:
    """Exchange a one-time code for a key. Returns {token, id, name} or None."""
    code = (code or "").strip().upper().replace("-", "").replace(" ", "")
    with _lock:
        exp = _pending.pop(code, None)
    if not exp or exp < time.time():
        return None
    token = secrets.token_urlsafe(32)
    cfg = appconfig.load()
    clients = list(cfg.get("peer_clients") or [])
    rec = {"id": secrets.token_hex(4), "name": (name or "Computer")[:60], "hash": _hash(token),
           "created": datetime.now().isoformat(timespec="seconds"),
           "last_seen": datetime.now().isoformat(timespec="seconds")}
    clients.append(rec)
    cfg["peer_clients"] = clients
    appconfig.save(cfg)
    print(f"[peers] linked computer may now read this PC: {rec['name']} ({rec['id']})")
    return {"token": token, "id": rec["id"], "name": my_name()}


def verify(token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    h = _hash(token)
    cfg = appconfig.load()
    for c in cfg.get("peer_clients") or []:
        if secrets.compare_digest(c.get("hash", ""), h):
            now = time.time()
            if now - _last_seen_write.get(c["id"], 0) > 300:
                _last_seen_write[c["id"]] = now
                c["last_seen"] = datetime.now().isoformat(timespec="seconds")
                try:
                    appconfig.save(cfg)
                except Exception:
                    pass
            return c
    return None


def list_clients() -> list:
    return [{k: v for k, v in c.items() if k != "hash"}
            for c in (appconfig.load().get("peer_clients") or [])]


def revoke_client(cid: str) -> bool:
    cfg = appconfig.load()
    before = cfg.get("peer_clients") or []
    after = [c for c in before if c.get("id") != cid]
    if len(after) == len(before):
        return False
    cfg["peer_clients"] = after
    appconfig.save(cfg)
    return True


# ---------- reading side ----------

def linked() -> list:
    return list(appconfig.load().get("linked_computers") or [])


def _secret_name(pid: str) -> str:
    return f"peer_token_{pid}"


def _norm_address(address: str) -> tuple:
    """'192.168.1.20', '192.168.1.20:8771', 'http://pc:8771/' -> (host, port)."""
    a = (address or "").strip()
    a = a.split("://", 1)[-1].strip("/").split("/")[0]
    host, _, p = a.partition(":")
    if not host:
        raise ValueError("Enter the other computer's address")
    return host, int(p) if p.isdigit() else 8771


def link(address: str, code: str) -> dict:
    """Exchange the other PC's one-time code for a key and remember it."""
    host, port = _norm_address(address)
    url = f"http://{host}:{port}"
    try:
        r = httpx.post(f"{url}/api/peer/pair", json={"code": code, "name": my_name()},
                       timeout=8, trust_env=False)
    except httpx.HTTPError as exc:
        raise RuntimeError(f"Could not reach {host}:{port}. Check that TimeScribe is running there, "
                           f"sharing is on, and Windows Firewall allows the port. ({type(exc).__name__})")
    if r.status_code == 429:
        raise RuntimeError("Too many wrong codes were tried on that computer. Wait 15 minutes, "
                           "then get a new code there.")
    if r.status_code == 403:
        raise RuntimeError("That computer is not sharing its activity. Turn on sharing there first.")
    if r.status_code != 200:
        raise RuntimeError("That code was not accepted. Codes are single-use and last 10 minutes.")
    data = r.json()
    pid = secrets.token_hex(4)
    appconfig.set_secret(_secret_name(pid), data["token"])
    cfg = appconfig.load()
    items = [p for p in (cfg.get("linked_computers") or []) if p.get("name") != data.get("name")]
    items.append({"id": pid, "name": data.get("name") or host, "host": host, "port": port,
                  "hostname": data.get("hostname") or "",
                  "added": datetime.now().isoformat(timespec="seconds")})
    cfg["linked_computers"] = items
    appconfig.save(cfg)
    _status[pid] = {"online": True, "error": "", "at": time.time()}
    print(f"[peers] linked to {items[-1]['name']} at {host}:{port}")
    return items[-1]


def unlink(pid: str) -> bool:
    cfg = appconfig.load()
    before = cfg.get("linked_computers") or []
    after = [p for p in before if p.get("id") != pid]
    if len(after) == len(before):
        return False
    cfg["linked_computers"] = after
    appconfig.save(cfg)
    try:
        appconfig.delete_secret(_secret_name(pid))
    except Exception:
        pass
    return True


def _hosts(p: dict) -> list:
    """Address to try first, then the PC's network name (survives a new IP)."""
    out = [p.get("host")]
    if p.get("hostname") and p["hostname"] not in out:
        out.append(p["hostname"])
    return [h for h in out if h]


def request(p: dict, path: str, params: Optional[dict] = None, timeout: float = 20.0,
            raw: bool = False):
    """GET from a linked computer. Returns parsed JSON (or the httpx response
    when raw=True), or None when it is unreachable / refuses."""
    pid = p["id"]
    if _down_until.get(pid, 0) > time.time():
        return None
    token = appconfig.get_secret(_secret_name(pid))
    if not token:
        _status[pid] = {"online": False, "error": "no key stored; link it again", "at": time.time()}
        return None
    err = "unreachable"
    for host in _hosts(p):
        try:
            r = httpx.get(f"http://{host}:{p.get('port', 8771)}{path}", params=params,
                          headers={HEADER: token}, trust_env=False,
                          timeout=httpx.Timeout(timeout, connect=2.5))
        except httpx.HTTPError as exc:
            err = f"unreachable ({type(exc).__name__})"
            continue
        if r.status_code == 200:
            _status[pid] = {"online": True, "error": "", "at": time.time()}
            return r if raw else r.json()
        err = {401: "this PC's link was revoked there; link it again",
               403: "sharing is turned off on that computer"}.get(r.status_code, f"error {r.status_code}")
        break
    _status[pid] = {"online": False, "error": err, "at": time.time()}
    _down_until[pid] = time.time() + 45          # don't stall every view while it's off
    return None


def status(refresh: bool = False) -> list:
    out = []
    for p in linked():
        if refresh:
            _down_until.pop(p["id"], None)
            request(p, "/api/peer/info", timeout=4)
        st = _status.get(p["id"]) or {}
        out.append({"id": p["id"], "name": p["name"], "address": f"{p.get('host')}:{p.get('port')}",
                    "added": p.get("added"), "online": st.get("online"), "error": st.get("error", "")})
    return out
