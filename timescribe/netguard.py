"""Request-origin checks and pairing-attempt limits.

The dashboard API has no login of its own on this PC: it trusts loopback.
That is only safe if a request really was meant for this app, so every
request is checked for:

  * Host header   -- must name this machine (127.0.0.1 / localhost for local
                     requests; a private IP or this PC's own name for LAN
                     ones). Stops DNS rebinding, where a web page's own domain
                     is re-pointed at 127.0.0.1 or the LAN address.
  * Origin / Sec-Fetch-Site -- a browser request to /api/ must come from this
                     app's own pages. Stops other web sites (or other local
                     web apps) from calling the API with the user's browser.

Non-browser clients (the tray app, the MCP server, a linked computer) send
neither header and are unaffected.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from typing import Optional
from urllib.parse import urlsplit

_UNSAFE = ("POST", "PUT", "PATCH", "DELETE")


def _split_host(value: str) -> str:
    """'127.0.0.1:8770' / '[::1]:8770' / 'PC-NAME' -> bare lowercase host."""
    v = (value or "").strip().lower()
    if v.startswith("["):
        return v[1:].split("]")[0]
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


def _own_names() -> set:
    names = set()
    try:
        h = socket.gethostname().lower()
        names |= {h, h + ".local", h + ".lan", h + ".home"}
        names.add(socket.getfqdn().lower())
    except Exception:
        pass
    return {n for n in names if n}


def host_allowed(host_header: str, client_is_loopback: bool) -> bool:
    host = _split_host(host_header)
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # A name: only this PC's own name, and never for loopback requests
        # (those always use 127.0.0.1/localhost).
        return (not client_is_loopback) and host in _own_names()
    if ip.is_loopback:
        return True
    return (not client_is_loopback) and (ip.is_private or ip.is_link_local)


def check(method: str, path: str, headers, client_is_loopback: bool) -> Optional[str]:
    """Return None when the request is acceptable, else a short reason."""
    host = headers.get("host", "")
    if not host_allowed(host, client_is_loopback):
        return "bad host"
    is_api = path.startswith("/api/")
    sfs = (headers.get("sec-fetch-site") or "").lower()
    if is_api and sfs and sfs not in ("same-origin", "none"):
        return "cross-site request"
    origin = headers.get("origin")
    if origin is not None and (is_api or method in _UNSAFE):
        if origin == "null":
            return "opaque origin"
        try:
            o = urlsplit(origin)
            if (o.netloc or "").lower() != host.strip().lower():
                # default ports may be omitted on one side only
                if _split_host(o.netloc) != _split_host(host) or (o.port or 0) != _port(host):
                    return "cross-origin request"
        except ValueError:
            return "bad origin"
    return None


def _port(host_header: str) -> int:
    v = (host_header or "").strip()
    tail = v.rsplit("]", 1)[-1] if v.startswith("[") else v
    if ":" in tail:
        p = tail.rsplit(":", 1)[1]
        return int(p) if p.isdigit() else 0
    return 0


# ---------- pairing attempt limits ----------
#
# A pairing/link code is 8 characters from a 32-letter alphabet and lives 10
# minutes, so guessing is already impractical; this caps it anyway. Per
# address: 5 wrong codes -> that address is refused for 15 minutes. Overall:
# 25 wrong codes in 10 minutes -> pairing is refused for everyone for 10
# minutes and outstanding codes are cancelled (see callers).

_lock = threading.Lock()
_fails: dict = {}                  # ip -> [timestamps]
_blocked: dict = {}                # ip -> until
_all_fails: list = []
_all_blocked_until = 0.0

PER_IP_MAX, PER_IP_WINDOW, PER_IP_BLOCK = 5, 600, 900
GLOBAL_MAX, GLOBAL_WINDOW, GLOBAL_BLOCK = 25, 600, 600


def pair_allowed(ip: str) -> bool:
    now = time.time()
    with _lock:
        if _all_blocked_until > now:
            return False
        return _blocked.get(ip or "?", 0) <= now


def pair_failed(ip: str) -> bool:
    """Record a wrong code. Returns True when this tripped the global limit
    (callers then cancel outstanding codes)."""
    global _all_blocked_until
    ip = ip or "?"
    now = time.time()
    with _lock:
        lst = [t for t in _fails.get(ip, []) if now - t < PER_IP_WINDOW] + [now]
        _fails[ip] = lst
        if len(lst) >= PER_IP_MAX:
            _blocked[ip] = now + PER_IP_BLOCK
            _fails[ip] = []
            print(f"[netguard] pairing blocked for {ip} for {PER_IP_BLOCK // 60} min (wrong codes)")
        _all_fails[:] = [t for t in _all_fails if now - t < GLOBAL_WINDOW] + [now]
        if len(_all_fails) >= GLOBAL_MAX:
            _all_blocked_until = now + GLOBAL_BLOCK
            _all_fails.clear()
            print("[netguard] pairing paused for everyone for 10 min (too many wrong codes)")
            return True
        if len(_fails) > 500:                      # keep the table small
            for k in [k for k, v in _fails.items() if not v]:
                _fails.pop(k, None)
    return False


def pair_succeeded(ip: str) -> None:
    with _lock:
        _fails.pop(ip or "?", None)
