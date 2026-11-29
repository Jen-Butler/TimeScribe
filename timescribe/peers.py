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

Transport: HTTPS only, using the sharing PC's own certificate authority (the
one phones install). The reading PC pins that CA at link time and accepts
nothing else afterwards. The link code is never sent: both sides derive a key
from it (scrypt) and prove knowledge of it over the CA's fingerprint, so a
machine in the middle presenting a different certificate cannot complete the
link, cannot learn the code, and cannot obtain the key.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import socket
import ssl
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


def _clean_text(v, limit: int) -> str:
    """A linked computer's strings are untrusted: one line, no control
    characters, bounded length."""
    s = "" if v is None else str(v)
    return re.sub(r"[\x00-\x1f\x7f]+", " ", s).strip()[:limit]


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


def _norm_code(code: str) -> str:
    return (code or "").strip().upper().replace("-", "").replace(" ", "")


def _kdf(code: str, nonce: str) -> bytes:
    """Slow key from the short code, so a captured proof can't be brute-forced."""
    return hashlib.scrypt(_norm_code(code).encode(), salt=bytes.fromhex(nonce),
                          n=2 ** 14, r=8, p=1, dklen=32)


def _one_cert(pem: str) -> str:
    """Canonical PEM of exactly one certificate, or ValueError. Anything
    else in the text (a second certificate, trailing data) is refused, so
    what gets fingerprinted is exactly what gets trusted."""
    import base64
    import re
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem or "", re.S)
    rest = re.sub(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", "", pem or "", flags=re.S)
    if len(blocks) != 1 or rest.strip():
        raise ValueError("expected exactly one certificate")
    der = base64.b64decode("".join(blocks[0].split()), validate=True)
    if not 200 <= len(der) <= 8192:
        raise ValueError("unexpected certificate size")
    return ssl.DER_cert_to_PEM_cert(der)


def _fp(pem: str) -> bytes:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(_one_cert(pem))).digest()


def _proof(key: bytes, role: bytes, fp: bytes) -> str:
    return hmac.new(key, role + b"|" + fp, hashlib.sha256).hexdigest()


def redeem_proof(nonce: str, proof: str, name: str, ca_pem: str) -> Optional[dict]:
    """Complete a link. The caller proves it knows a pending code AND saw this
    PC's real CA. Returns {token, id, name, server_proof} or None."""
    nonce = (nonce or "").strip().lower()
    if len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce) or not proof or not ca_pem:
        return None
    fp = _fp(ca_pem)
    with _lock:
        codes = [c for c, e in _pending.items() if e >= time.time()][:5]
    hit = key = None
    for c in codes:
        k = _kdf(c, nonce)
        if hmac.compare_digest(_proof(k, b"client", fp), proof.strip().lower()):
            hit, key = c, k
            break
    if hit is None:
        return None
    with _lock:
        if _pending.pop(hit, None) is None:          # raced: already used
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
    return {"token": token, "id": rec["id"], "name": my_name(),
            "server_proof": _proof(key, b"server", fp)}


def verify(token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    h = _hash(token)
    cfg = appconfig.load()
    for c in cfg.get("peer_clients") or []:
        if secrets.compare_digest(c.get("hash", ""), h):
            from timescribe import mobile as _m
            if _m.idle_expired(c):
                return None
            now = time.time()
            if now - _last_seen_write.get(c["id"], 0) > 300:
                _last_seen_write[c["id"]] = now
                stamp, cid = datetime.now().isoformat(timespec="seconds"), c["id"]

                def _touch(x):
                    for y in x.get("peer_clients") or []:
                        if y.get("id") == cid:
                            y["last_seen"] = stamp
                try:
                    appconfig.update(_touch)
                except Exception:
                    pass
            return c
    return None


def list_clients() -> list:
    from timescribe import mobile as _m
    return [{**{k: v for k, v in c.items() if k != "hash"}, "expired": _m.idle_expired(c)}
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
    return host, int(p) if p.isdigit() else 8772


_ctx_cache: dict = {}


def _pinned_ctx(ca_pem: str) -> ssl.SSLContext:
    """Trust exactly one authority: the linked PC's own CA. The name on the
    certificate is not checked (the PC's address can change); only that PC
    holds the CA key, so only it can present a certificate this accepts."""
    ctx = _ctx_cache.get(ca_pem)
    if ctx is None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=_one_cert(ca_pem))
        if len(_ctx_cache) > 20:
            _ctx_cache.clear()
        _ctx_cache[ca_pem] = ctx
    return ctx


def link(address: str, code: str) -> dict:
    """Link to a sharing PC: fetch its CA, prove knowledge of the one-time
    code bound to that CA, check the PC proves the same, then keep the key."""
    host, port = _norm_address(address)
    url = f"https://{host}:{port}"
    if not _norm_code(code):
        raise ValueError("Enter the link code")
    unreachable = RuntimeError(
        f"Could not reach {host}:{port}. Check that TimeScribe is running and updated there, "
        f"sharing is on, and Windows Firewall allows port {port}.")
    try:
        # The CA is public; what makes it trustworthy is the proof exchange below.
        first = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        first.check_hostname = False
        first.verify_mode = ssl.CERT_NONE
        r = httpx.get(f"{url}/api/peer/ca", timeout=8, trust_env=False, verify=first)
    except httpx.HTTPError:
        raise unreachable
    if r.status_code == 403:
        raise RuntimeError("That computer is not sharing its activity. Turn on sharing there first.")
    if r.status_code != 200 or "BEGIN CERTIFICATE" not in r.text:
        raise unreachable
    try:
        ca_pem = _one_cert(r.text[:20000])      # pin and fingerprint the same single cert
        fp = _fp(ca_pem)
    except Exception:
        raise RuntimeError("That computer sent an unexpected certificate, so nothing was linked.")
    nonce = secrets.token_hex(16)
    key = _kdf(code, nonce)
    try:
        r = httpx.post(f"{url}/api/peer/pair", timeout=15, trust_env=False, verify=_pinned_ctx(ca_pem),
                       json={"nonce": nonce, "proof": _proof(key, b"client", fp), "name": my_name()})
    except httpx.HTTPError:
        raise unreachable
    if r.status_code == 429:
        raise RuntimeError("Too many wrong codes were tried on that computer. Wait 15 minutes, "
                           "then get a new code there.")
    if r.status_code == 403:
        raise RuntimeError("That computer is not sharing its activity. Turn on sharing there first.")
    if r.status_code != 200:
        raise RuntimeError("That code was not accepted. Codes are single-use and last 10 minutes.")
    data = r.json()
    if not hmac.compare_digest(str(data.get("server_proof", "")), _proof(key, b"server", fp)):
        raise RuntimeError("Could not verify that computer's identity, so nothing was linked. "
                           "Get a new code and try again on a network you trust.")
    pid = secrets.token_hex(4)
    appconfig.set_secret(_secret_name(pid), data["token"])
    cfg = appconfig.load()
    # The other PC's identity is its certificate, not the name it reports.
    def _same(p):
        try:
            return _fp(p.get("ca_pem") or "") == fp
        except Exception:
            return False
    old = [p for p in (cfg.get("linked_computers") or []) if _same(p)]
    items = [p for p in (cfg.get("linked_computers") or []) if not _same(p)]
    name = _clean_text(data.get("name"), 60) or host
    if any(p.get("name") == name for p in items):          # a different PC already uses that name
        name = f"{name} ({host})"
    hn = str(data.get("hostname") or "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", hn):
        hn = ""
    items.append({"id": pid, "name": name, "host": host, "port": port,
                  "hostname": hn, "ca_pem": ca_pem,
                  "added": datetime.now().isoformat(timespec="seconds")})
    cfg["linked_computers"] = items
    appconfig.save(cfg)
    for p in old:                                   # replaced an earlier link to the same PC
        try:
            appconfig.delete_secret(_secret_name(p["id"]))
        except Exception:
            pass
    _status[pid] = {"online": True, "error": "", "at": time.time()}
    print(f"[peers] linked to {items[-1]['name']} at {host}:{port} (encrypted, CA pinned)")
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


def _remember_host(pid: str, host: str) -> None:
    """The stored address stopped answering but the PC's name did (its IP
    changed): try the name first from now on."""
    try:
        cfg = appconfig.load()
        for x in cfg.get("linked_computers") or []:
            if x.get("id") == pid and x.get("host") != host:
                print(f"[peers] {x.get('name')} moved: {x.get('host')} no longer answers, using {host}")
                x["host"] = host
                appconfig.save(cfg)
    except Exception as exc:
        print(f"[peers] could not remember new address: {exc}")


MAX_JSON_BYTES = 30 * 1024 * 1024        # a full day of activity is a few MB
MAX_FILE_BYTES = 25 * 1024 * 1024        # one screenshot


def request(p: dict, path: str, params: Optional[dict] = None, timeout: float = 20.0,
            raw: bool = False):
    """GET from a linked computer. Returns parsed JSON (or the body bytes
    when raw=True), or None when it is unreachable, refuses, or sends
    something oversized or unparseable."""
    pid = p["id"]
    if _down_until.get(pid, 0) > time.time():
        return None
    if not p.get("ca_pem"):
        _status[pid] = {"online": False, "at": time.time(),
                        "error": "links are now encrypted; unlink and link this computer again"}
        return None
    token = appconfig.get_secret(_secret_name(pid))
    if not token:
        _status[pid] = {"online": False, "error": "no key stored; link it again", "at": time.time()}
        return None
    err = "unreachable"
    for host in _hosts(p):
        try:
            cap = MAX_FILE_BYTES if raw else MAX_JSON_BYTES
            with httpx.stream("GET", f"https://{host}:{p.get('port', 8772)}{path}", params=params,
                              headers={HEADER: token}, trust_env=False,
                              verify=_pinned_ctx(p["ca_pem"]),
                              timeout=httpx.Timeout(timeout, connect=2.5)) as r:
                status_code, body = r.status_code, bytearray()
                if status_code == 200:
                    for chunk in r.iter_bytes(1 << 16):
                        body += chunk
                        if len(body) > cap:
                            raise ValueError("response too large")
        except httpx.ConnectError as exc:
            # A certificate we don't accept also lands here: never fall through to it.
            cause = repr(getattr(exc, "__cause__", "") or exc)
            if "CERTIFICATE_VERIFY_FAILED" in cause or "SSL" in cause.upper():
                err = "that address answered with the wrong certificate; not trusted"
                break
            err = "unreachable"
            continue
        except httpx.HTTPError as exc:
            err = f"unreachable ({type(exc).__name__})"
            continue
        except ValueError as exc:
            err = str(exc)
            break
        if status_code == 200:
            if raw:
                out = bytes(body)
            else:
                try:
                    import json as _json
                    out = _json.loads(bytes(body))
                    if not isinstance(out, dict):
                        raise ValueError("not an object")
                except ValueError:
                    err = "sent data this PC could not read"
                    break
            _status[pid] = {"online": True, "error": "", "at": time.time()}
            if host != p.get("host"):
                _remember_host(pid, host)
            return out
        err = {401: "this PC's link was revoked there; link it again",
               403: "sharing is turned off on that computer",
               426: "that computer needs updating"}.get(status_code, f"error {status_code}")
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
