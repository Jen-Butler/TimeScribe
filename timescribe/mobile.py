"""Mobile access: a second listener on the LAN, locked to paired devices.

Design
- The dashboard keeps binding 127.0.0.1 only. When mobile access is enabled
  a second uvicorn server serves the SAME FastAPI app on the LAN (0.0.0.0,
  mobile_port). Nothing is exposed beyond the local network; the gate below
  also refuses any client that is not on a private/link-local address.
- Pairing: the PC mints a one-time code (10 min) shown as a QR + URL. The
  phone opens /m/pair?code=... once; the server answers with a long-lived
  device credential in an HttpOnly cookie and remembers only its SHA-256.
  From then on the phone is recognised until revoked from Settings. No app
  data is stored on the phone -- just that opaque key.
- Remote (non-loopback) requests are allow-listed to the endpoints the
  phone page needs. Settings, secrets, logs, update/restart, screenshots
  and the mobile admin endpoints are loopback-only regardless of cookie.
"""
from __future__ import annotations

import hashlib
import ipaddress
import secrets
import socket
import threading
import time
from datetime import datetime
from typing import Optional

from timescribe import appconfig

COOKIE = "ts_device"
PAIR_TTL_S = 600            # a pairing code lives 10 minutes
TOKEN_MAX_AGE_S = 365 * 24 * 3600
IDLE_EXPIRY_DAYS = 90        # a phone key unused this long stops working


def idle_expired(rec: dict) -> bool:
    """True when a device/computer key has not been used for IDLE_EXPIRY_DAYS."""
    try:
        seen = datetime.fromisoformat(rec.get("last_seen") or rec.get("created") or "")
    except ValueError:
        return False
    return (datetime.now() - seen).days >= IDLE_EXPIRY_DAYS

_pending: dict[str, float] = {}          # code -> expiry epoch
_lock = threading.Lock()
_server = None                           # uvicorn.Server for the LAN listener
_server_thread: Optional[threading.Thread] = None
_last_seen_write: dict[str, float] = {}


# ---------- helpers ----------

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_loopback(host: str) -> bool:
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


def is_private(host: str) -> bool:
    """LAN / VPN addresses only. Refuses public internet sources even if a
    router were misconfigured to forward the port."""
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return False
    return ip.is_private or ip.is_link_local or ip.is_loopback


def lan_ip() -> str:
    """Best-guess LAN IPv4: the interface the OS would use to reach the
    internet (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def port() -> int:
    return int(appconfig.load().get("mobile_port", 8771) or 8771)


def enabled() -> bool:
    return bool(appconfig.load().get("mobile_enabled", False))


def https_enabled() -> bool:
    """Always on: phones only ever get the app over HTTPS. (The old
    `mobile_https` setting is ignored.)"""
    return True


def https_port() -> int:
    return port() + 1


def base_url() -> str:
    """Plain-HTTP address (pairing + certificate setup)."""
    return f"http://{lan_ip()}:{port()}"


def https_url() -> str:
    return f"https://{lan_ip()}:{https_port()}"


# ---------- pairing ----------

def new_pairing_code() -> dict:
    """Mint a one-time pairing code. Human-typable (no 0/O/1/I)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(8))
    exp = time.time() + PAIR_TTL_S
    with _lock:
        # keep the table small: drop expired codes
        for c, e in list(_pending.items()):
            if e < time.time():
                _pending.pop(c, None)
        _pending[code] = exp
    # The code rides in the URL FRAGMENT: browsers never send a fragment over
    # the network, so nothing secret crosses plain HTTP. The start page hands
    # it to the HTTPS pairing page, which is where it is first transmitted.
    url = f"{base_url()}/m/start#{code}"
    return {"code": code, "url": url, "expires_in": PAIR_TTL_S, "qr_png": _qr_svg(url)}


def _qr_svg(text: str) -> str:
    """QR as a data: URI (PNG, 4-module quiet zone, big modules). A PNG with a
    generous quiet zone scans as a link reliably; small vector QRs on screen
    tend to be read by phone cameras as a 'document'."""
    try:
        import base64
        import io
        try:
            import segno
        except ImportError:                       # use the vendored copy
            from timescribe._vendor import segno
        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="png", scale=10, border=4,
                                         dark="#000000", light="#ffffff")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception as exc:              # segno missing -> type the URL instead
        print(f"[mobile] QR unavailable: {exc}")
        return ""


def cancel_pending() -> None:
    """Drop every outstanding pairing code (too many wrong guesses)."""
    with _lock:
        _pending.clear()


def redeem_pairing_code(code: str, device_name: str) -> Optional[str]:
    """Consume a pairing code; returns the new device token (plaintext, to
    be set as the cookie) or None if the code is unknown/expired."""
    code = (code or "").strip().upper().replace("-", "")
    with _lock:
        exp = _pending.pop(code, None)
    if not exp or exp < time.time():
        return None
    token = secrets.token_urlsafe(32)
    cfg = appconfig.load()
    devices = list(cfg.get("mobile_devices") or [])
    devices.append({
        "id": secrets.token_hex(4),
        "name": (device_name or "Phone")[:80],
        "hash": _hash(token),
        "secure": True,                      # key issued over HTTPS only
        "created": datetime.now().isoformat(timespec="seconds"),
        "last_seen": datetime.now().isoformat(timespec="seconds"),
    })
    cfg["mobile_devices"] = devices
    appconfig.save(cfg)
    print(f"[mobile] paired new device: {devices[-1]['name']} ({devices[-1]['id']})")
    return token


def verify_token(token: Optional[str]) -> Optional[dict]:
    """Return the device record for a valid cookie token, else None.
    Touches last_seen at most once a minute per device."""
    if not token:
        return None
    h = _hash(token)
    cfg = appconfig.load()
    for d in cfg.get("mobile_devices") or []:
        if not d.get("secure"):
            continue          # paired before pairing was encrypted: key may have been seen; pair again
        if secrets.compare_digest(d.get("hash", ""), h):
            if idle_expired(d):
                return None
            now = time.time()
            if now - _last_seen_write.get(d["id"], 0) > 60:
                _last_seen_write[d["id"]] = now
                stamp, did = datetime.now().isoformat(timespec="seconds"), d["id"]

                def _touch(c):
                    for x in c.get("mobile_devices") or []:
                        if x.get("id") == did:      # still paired (not revoked meanwhile)
                            x["last_seen"] = stamp
                try:
                    appconfig.update(_touch)
                except Exception:
                    pass
            return d
    return None


def list_devices() -> list[dict]:
    return [{**{k: v for k, v in d.items() if k != "hash"}, "stale": not d.get("secure"),
             "expired": idle_expired(d)}
            for d in (appconfig.load().get("mobile_devices") or [])]


def revoke_device(device_id: str) -> bool:
    cfg = appconfig.load()
    before = cfg.get("mobile_devices") or []
    after = [d for d in before if d.get("id") != device_id]
    if len(after) == len(before):
        return False
    cfg["mobile_devices"] = after
    appconfig.save(cfg)
    print(f"[mobile] revoked device {device_id}")
    return True


# ---------- local certificate authority (for HTTPS -> installable PWA) ----------
#
# Chrome only offers "Install app" on a secure origin, and a plain IP on the
# LAN can't get a public certificate. So TimeScribe mints its own CA once,
# the phone installs that CA (one-time), and the server certificate -- which
# names the PC's LAN IP -- is then trusted. Private key never leaves the PC.

def _cert_dir():
    from pathlib import Path
    from platformdirs import user_data_dir
    d = Path(user_data_dir("timescribe")) / "mobile_ca"
    d.mkdir(parents=True, exist_ok=True)
    return d


def ca_cert_path():
    return _cert_dir() / "TimeScribe-CA.crt"


_PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                 "100.64.0.0/10", "127.0.0.0/8")


def _permitted_names(x509, _ip) -> list:
    host = socket.gethostname()
    return ([x509.DNSName(host), x509.DNSName(f"{host}.local"), x509.DNSName("localhost")]
            + [x509.IPAddress(_ip.ip_network(n)) for n in _PRIVATE_NETS])


def _within_constraints(x509, ca, sans: list) -> list:
    """Drop SANs the CA's name constraints don't permit (e.g. after the PC
    was renamed): one out-of-bounds name would invalidate the whole
    certificate. An unconstrained (older) CA permits everything."""
    try:
        nc = ca.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return sans
    dns = [g.value.lower() for g in (nc.permitted_subtrees or []) if isinstance(g, x509.DNSName)]
    nets = [g.value for g in (nc.permitted_subtrees or []) if isinstance(g, x509.IPAddress)]
    out = []
    for s in sans:
        if isinstance(s, x509.DNSName):
            v = s.value.lower()
            if any(v == d or v.endswith("." + d) for d in dns):
                out.append(s)
        elif isinstance(s, x509.IPAddress):
            if any(s.value.version == n.version and s.value in n for n in nets):
                out.append(s)
    return out


def ca_constrained() -> Optional[bool]:
    """Whether this PC's CA is restricted to its own names/private addresses
    (None if there is no CA yet)."""
    try:
        from cryptography import x509
        p = ca_cert_path()
        if not p.exists():
            return None
        ca = x509.load_pem_x509_certificate(p.read_bytes())
        try:
            ca.extensions.get_extension_for_class(x509.NameConstraints)
            return True
        except x509.ExtensionNotFound:
            return False
    except Exception:
        return None


def replace_ca(fastapi_app) -> bool:
    """Throw away the CA and server certificate and mint new ones. Every
    phone must install the new certificate and pair again; every computer
    that reads this PC must link again."""
    global _https_server, _https_thread
    d = _cert_dir()
    if https_listening():
        _stop(_https_server, _https_thread)
        _https_server = _https_thread = None
    try:
        appconfig.delete_secret("mobile_ca_key")
    except Exception:
        pass
    for n in ("ca.key", "TimeScribe-CA.crt", "server.key", "server.crt"):
        try:
            (d / n).unlink()
        except OSError:
            pass
    cfg = appconfig.load()
    cfg["mobile_devices"] = []          # their trust in this PC is gone with the old CA
    cfg["peer_clients"] = []
    appconfig.save(cfg)
    ok = ensure_certs() is not None
    apply(fastapi_app)
    print("[mobile] certificate authority replaced; phones and linked computers must be set up again")
    return ok


def ensure_certs() -> Optional[tuple]:
    """Return (server_cert, server_key) paths, creating the CA and/or server
    cert as needed. The server cert is re-issued when the LAN IP changes or
    it is within 30 days of expiry. None if `cryptography` is unavailable."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception as exc:
        print(f"[mobile] HTTPS unavailable (cryptography missing): {exc}")
        return None
    import datetime as _dt
    import ipaddress as _ip
    d = _cert_dir()
    ca_key_p, ca_crt_p = d / "ca.key", ca_cert_path()
    sv_key_p, sv_crt_p = d / "server.key", d / "server.crt"
    now = _dt.datetime.now(_dt.timezone.utc)

    def _write_key(path, key):
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))

    def _ca_key_pem() -> Optional[bytes]:
        """The CA private key. Kept in Windows Credential Manager, not on
        disk: phones install this CA as a trusted root, so the key must not
        sit in a plain file. A key file from an older version is moved in."""
        try:
            v = appconfig.get_secret("mobile_ca_key")
        except Exception:
            v = None
        if v:
            if ca_key_p.exists():
                try:
                    ca_key_p.unlink()
                except OSError:
                    pass
            return v.encode("ascii")
        if ca_key_p.exists():
            pem = ca_key_p.read_bytes()
            try:
                appconfig.set_secret("mobile_ca_key", pem.decode("ascii"))
                if appconfig.get_secret("mobile_ca_key") == pem.decode("ascii"):
                    ca_key_p.unlink()
                    print("[mobile] moved the CA private key into the credential store")
            except Exception as exc:
                print(f"[mobile] CA key stays on disk (credential store unavailable: {exc})")
            return pem
        return None

    # CA (10 years)
    if not (ca_crt_p.exists() and _ca_key_pem()):
        ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"TimeScribe Local CA ({socket.gethostname()})"),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TimeScribe")])
        ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - _dt.timedelta(days=1))
              .not_valid_after(now + _dt.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              # Phones install this CA as a trusted root. Restrict what it can
              # ever vouch for to this PC's own names and private addresses,
              # so even a stolen key cannot impersonate a real web site.
              .add_extension(x509.NameConstraints(permitted_subtrees=_permitted_names(x509, _ip),
                                                  excluded_subtrees=None), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                           content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False,
                                           encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        _pem = ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        try:
            appconfig.set_secret("mobile_ca_key", _pem.decode("ascii"))
            if appconfig.get_secret("mobile_ca_key") != _pem.decode("ascii"):
                raise RuntimeError("read-back mismatch")
        except Exception as exc:
            print(f"[mobile] CA key kept on disk (credential store unavailable: {exc})")
            _write_key(ca_key_p, ca_key)
        ca_crt_p.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        print("[mobile] created local CA")
        for p_ in (sv_key_p, sv_crt_p):
            if p_.exists():
                p_.unlink()
    ca_key = serialization.load_pem_private_key(_ca_key_pem(), password=None)
    ca = x509.load_pem_x509_certificate(ca_crt_p.read_bytes())

    # Server cert: must name the current LAN IP; iOS caps TLS leaf validity
    # at 825 days for manually trusted roots, so issue for ~2 years.
    ip = lan_ip()
    reissue = True
    if sv_key_p.exists() and sv_crt_p.exists():
        try:
            cur = x509.load_pem_x509_certificate(sv_crt_p.read_bytes())
            san = cur.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            ips = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
            exp = cur.not_valid_after_utc if hasattr(cur, "not_valid_after_utc") else cur.not_valid_after.replace(tzinfo=_dt.timezone.utc)
            reissue = ip not in ips or exp - now < _dt.timedelta(days=30)
        except Exception:
            reissue = True
    if reissue:
        key = ec.generate_private_key(ec.SECP256R1())
        host = socket.gethostname()
        sans = [x509.IPAddress(_ip.ip_address(ip)), x509.DNSName(host), x509.DNSName(f"{host}.local"),
                x509.DNSName("localhost"), x509.IPAddress(_ip.ip_address("127.0.0.1"))]
        sans = _within_constraints(x509, ca, sans)      # never issue a name the CA may not sign
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"TimeScribe {ip}")]))
                .issuer_name(ca.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(days=1))
                .not_valid_after(now + _dt.timedelta(days=820))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, key_agreement=False,
                                             content_commitment=False, data_encipherment=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        _write_key(sv_key_p, key)
        sv_crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca_crt_p.read_bytes())
        print(f"[mobile] issued server certificate for {ip}")
    return sv_crt_p, sv_key_p


# ---------- the LAN listener ----------

_https_server = None
_https_thread: Optional[threading.Thread] = None


def _alive(server, thread) -> bool:
    return bool(server is not None and thread is not None and thread.is_alive() and not server.should_exit)


def listening() -> bool:
    return _alive(_server, _server_thread)


def https_listening() -> bool:
    return _alive(_https_server, _https_thread)


def _spawn(fastapi_app, bind_port: int, name: str, **ssl):
    import uvicorn
    config = uvicorn.Config(fastapi_app, host="0.0.0.0", port=bind_port, log_level="warning", **ssl)
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None     # not the main thread

    def _run():
        try:
            server.run()
        except Exception as exc:
            print(f"[mobile] {name} listener stopped: {exc}")

    th = threading.Thread(target=_run, daemon=True, name=name)
    th.start()
    return server, th


def start_listener(fastapi_app) -> None:
    """Start the plain-HTTP listener (pairing + certificate setup, and the
    app itself as a fallback). Idempotent."""
    global _server, _server_thread
    if listening():
        return
    _server, _server_thread = _spawn(fastapi_app, port(), "mobile-http")
    print(f"[mobile] listening on {base_url()}")


def start_https_listener(fastapi_app) -> None:
    global _https_server, _https_thread
    if https_listening():
        return
    certs = ensure_certs()
    if not certs:
        return
    crt, key = certs
    _https_server, _https_thread = _spawn(fastapi_app, https_port(), "mobile-https",
                                          ssl_certfile=str(crt), ssl_keyfile=str(key))
    print(f"[mobile] listening on {https_url()}")


def _stop(server, thread):
    if server is not None:
        server.should_exit = True
        if thread is not None:
            thread.join(timeout=5)


def stop_listener() -> None:
    global _server, _server_thread, _https_server, _https_thread
    _stop(_server, _server_thread)
    _stop(_https_server, _https_thread)
    if _server is not None or _https_server is not None:
        print("[mobile] LAN listeners stopped")
    _server = _server_thread = _https_server = _https_thread = None


def apply(fastapi_app) -> None:
    """Reconcile the listeners with the current settings (called at startup
    and after Settings are saved). Plain HTTP serves phones only; linked
    computers are HTTPS-only, so sharing needs just the HTTPS listener."""
    global _server, _server_thread, _https_server, _https_thread
    from timescribe import peers
    want_http = enabled()                 # bootstrap page + certificate download only
    want_https = enabled() or peers.sharing_enabled()
    if listening() and (not want_http or _server.config.port != port()):
        _stop(_server, _server_thread)
        _server = _server_thread = None
    if want_http:
        start_listener(fastapi_app)
    if https_listening() and (not want_https or _https_server.config.port != https_port()):
        _stop(_https_server, _https_thread)
        _https_server = _https_thread = None
    if want_https:
        start_https_listener(fastapi_app)


def ca_fingerprint() -> str:
    """Short, comparable form of the CA's SHA-256 fingerprint, e.g.
    'A1B2 C3D4 E5F6 0718'. Shown on the PC and on the phone's setup page."""
    import ssl
    pem = ca_pem()
    if not pem:
        return ""
    h = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def ca_pem() -> Optional[str]:
    """This PC's CA certificate (public), creating it if needed."""
    if not ensure_certs():
        return None
    p = ca_cert_path()
    return p.read_text(encoding="ascii") if p.exists() else None


# ---------- Windows Firewall ----------

FW_RULE = "TimeScribe Mobile"


_fw_cache: dict = {"at": 0.0, "value": None, "running": False}


def _fw_ports() -> list:
    """Ports that must be open for what is currently switched on."""
    from timescribe import peers
    return ([port()] if enabled() else []) + (
        [https_port()] if (enabled() or peers.sharing_enabled()) else [])


def _fw_query() -> Optional[bool]:
    """True only if every port the listeners use is covered."""
    ports = _fw_ports()
    if not ports:
        return True
    results = [_fw_query_port(p) for p in ports]
    if any(r is None for r in results):
        return None
    return all(results)


def _fw_query_port(p: int) -> Optional[bool]:
    """Parse `netsh advfirewall firewall show rule name=all dir=in`: fast,
    unprivileged, and -- unlike Get-NetFirewallPortFilter -- doesn't abort
    with 'Access is denied' on protected rules. A rule counts if it is
    enabled, Allow, TCP or Any protocol, and its LocalPort explicitly lists
    the mobile port (a single port, a list, or a range). Program rules with
    LocalPort 'Any' are ignored: they don't open the port for this process."""
    import re
    import subprocess
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule",
                            "name=all", "dir=in"], capture_output=True, text=True,
                           timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception as exc:
        print(f"[mobile] firewall check failed: {exc}")
        return None
    text = r.stdout or ""
    if not text.strip():
        return None

    def covers(ports: str) -> bool:
        for part in ports.replace(" ", "").split(","):
            if not part or part.lower() == "any":
                continue
            if part.isdigit() and int(part) == p:
                return True
            m = re.fullmatch(r"(\d+)-(\d+)", part)
            if m and int(m.group(1)) <= p <= int(m.group(2)):
                return True
        return False

    for block in re.split(r"\n\s*\n", text):
        fields = {}
        for line in block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip().lower()] = v.strip()
        if not fields.get("rule name"):
            continue
        if fields.get("enabled", "").lower() != "yes":
            continue
        if fields.get("action", "").lower() != "allow":
            continue
        if fields.get("protocol", "").upper() not in ("TCP", "ANY"):
            continue
        if covers(fields.get("localport", "")):
            return True
    return False


def firewall_rule_exists(force: bool = False) -> Optional[bool]:
    """True if an enabled inbound Allow rule explicitly covers the mobile
    port (any name -- a hand-made rule counts); False if none; None while
    the check is still running. The PowerShell query takes several seconds,
    so it runs in a background thread and the result is cached for 5 min."""
    import sys
    if not sys.platform.startswith("win"):
        return None
    want = tuple(_fw_ports())
    # A cached answer only counts for the same set of ports: turning sharing
    # or mobile access on changes what has to be open.
    fresh = time.time() - _fw_cache["at"] < 300 and _fw_cache.get("ports") == want
    if (fresh and not force) or _fw_cache["running"]:
        return _fw_cache["value"] if fresh else None

    def _run():
        try:
            _fw_cache["value"] = _fw_query()
            _fw_cache["ports"] = want
            _fw_cache["at"] = time.time()
        finally:
            _fw_cache["running"] = False

    _fw_cache["running"] = True
    threading.Thread(target=_run, daemon=True, name="fw-check").start()
    return _fw_cache["value"] if fresh else None


def open_firewall() -> str:
    """Add an inbound allow rule for the mobile port on PRIVATE networks
    only, via an elevated PowerShell (Windows shows a UAC prompt)."""
    import subprocess
    ports = f"{port()},{https_port()}"
    inner = (f"netsh advfirewall firewall delete rule name=\"{FW_RULE}\" | Out-Null; "
             f"netsh advfirewall firewall add rule name=\"{FW_RULE}\" dir=in action=allow "
             f"protocol=TCP localport={ports} profile=private")
    ps = f"Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-Command','{inner}'"
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                   capture_output=True, text=True, timeout=120,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    firewall_rule_exists(force=True)
    return "requested"
