"""Main desktop app: FastAPI server (background thread) + system tray icon.
'Open Dashboard' launches an Edge app-mode window (chromeless, feels native);
falls back to the default browser.
"""
from __future__ import annotations
import shutil
import subprocess
import threading
import webbrowser

import uvicorn
from PIL import Image, ImageDraw
import pystray

from timescribe import appconfig


def _make_icon_image() -> Image.Image:
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse([4, 4, 60, 60], fill=(56, 189, 248, 255))       # sky blue disc
    d.ellipse([20, 20, 44, 44], fill=(15, 23, 42, 255))       # dark core
    return img


def _dashboard_url() -> str:
    port = appconfig.load().get("ui_port", 8770)
    return f"http://127.0.0.1:{port}"


_dash_proc = None


def _edge_path() -> str:
    return (shutil.which("msedge")
            or r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def _dash_profile_dir() -> str:
    import os
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
                        "timescribe", "dashboard-window")


def open_dashboard(icon=None, item=None):
    """Open the dashboard. On the VERY FIRST launch we open a normal Edge
    window (address bar visible) so the user can install TimeScribe as a
    PWA -- the install (+) icon only shows with browser chrome. After that
    first run we switch to a chromeless --app window (feels native, own
    icon). A dedicated user-data-dir keeps it a standalone app window.
    Reuses an already-open window."""
    global _dash_proc
    if _dash_proc is not None and _dash_proc.poll() is None:
        return  # our dashboard window is already open
    url = _dashboard_url()
    cfg = appconfig.load()
    first_run = not cfg.get("dashboard_shown_once", False)
    common = [f"--user-data-dir={_dash_profile_dir()}",
              "--no-first-run", "--no-default-browser-check"]
    try:
        if first_run:
            # chromed window so Edge's Install-as-app entry point is visible
            _dash_proc = subprocess.Popen(
                [_edge_path(), url, *common, "--window-size=1024,860"])
            cfg["dashboard_shown_once"] = True
            appconfig.save(cfg)
        else:
            _dash_proc = subprocess.Popen(
                [_edge_path(), f"--app={url}", *common, "--window-size=980,800"])
    except (OSError, FileNotFoundError):
        webbrowser.open(url)


def open_install_window() -> bool:
    """Open the dashboard in a NORMAL Edge window (address bar + ⋯ visible)
    so the user can install it as a PWA. With the service worker + manifest
    now served, Edge shows an install (+) icon in the address bar and an
    Apps > 'Install TimeScribe' entry. Installing registers TimeScribe as
    its own Windows app (own icon, own window) that reopens correctly.
    Uses the same dedicated profile as the app window. Returns True if an
    Edge window was launched."""
    url = _dashboard_url()
    try:
        subprocess.Popen([
            _edge_path(), url,                       # plain URL -> chromed window
            f"--user-data-dir={_dash_profile_dir()}",
            "--no-first-run", "--no-default-browser-check",
            "--window-size=1024,860",
        ])
        return True
    except (OSError, FileNotFoundError):
        webbrowser.open(url)
        return False


def _launcher_target():
    """(target, arguments, icon) for a shortcut that starts TimeScribe.

    Frozen: TimeScribe.exe launches the tray+dashboard directly and carries
    its own icon. A second launch just tells the running instance to show
    the dashboard (see main()), so the shortcut always reopens correctly.
    Dev: fall back to pythonw -m timescribe with the repo icon."""
    import sys, os
    if getattr(sys, "frozen", False):
        exe = sys.executable                     # ...\TimeScribe.exe
        return exe, "", exe                      # exe embeds the icon
    # dev checkout
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.exists(pyw):
        pyw = sys.executable
    ico = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "pad.ico")
    return pyw, "-m timescribe", (ico if os.path.exists(ico) else pyw)


def create_desktop_shortcut() -> str:
    """Create a Desktop shortcut that launches TimeScribe with its own icon.

    Pinning the dashboard window pins Edge (it's a chromeless --app window);
    the thing to pin is TimeScribe itself. This drops a real .lnk on the
    Desktop pointing at the launcher, resolving the Desktop via Windows so
    OneDrive-redirected desktops work. Returns the shortcut path."""
    import subprocess as _sp
    target, args, icon = _launcher_target()
    workdir = __import__("os").path.dirname(target)
    # Build the shortcut through WScript.Shell so no extra deps are needed.
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$desk = [Environment]::GetFolderPath('Desktop'); "
        "$lnk = Join-Path $desk 'TimeScribe.lnk'; "
        "$s = $ws.CreateShortcut($lnk); "
        f"$s.TargetPath = '{target}'; "
        f"$s.Arguments = '{args}'; "
        f"$s.WorkingDirectory = '{workdir}'; "
        f"$s.IconLocation = '{icon},0'; "
        "$s.Description = 'TimeScribe'; "
        "$s.Save(); "
        "Write-Output $lnk"
    )
    out = _sp.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                  capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise RuntimeError((out.stderr or out.stdout or "shortcut creation failed").strip())
    return (out.stdout or "").strip() or "Desktop\\TimeScribe.lnk"


def _run_server():
    port = appconfig.load().get("ui_port", 8770)
    from timescribe.server import app as fastapi_app
    # Optional LAN listener for paired phones (Settings > Mobile).
    try:
        from timescribe import mobile
        mobile.apply(fastapi_app)
    except Exception as exc:
        print(f"[mobile] startup: {exc}")
    uvicorn.run(fastapi_app, host="127.0.0.1", port=port, log_level="warning")


class _Tee:
    """Write to the log file and (if present) the original console stream,
    so app.log is complete no matter how the app was launched."""
    def __init__(self, log_file, console):
        self._log = log_file
        self._console = console

    def write(self, s):
        self._log.write(s)
        if self._console is not None:
            try:
                self._console.write(s)
            except Exception:
                pass
        return len(s)

    def flush(self):
        self._log.flush()
        if self._console is not None:
            try:
                self._console.flush()
            except Exception:
                pass

    # Libraries (uvicorn, click, colorama) probe these on sys.stdout.
    def isatty(self):
        return bool(self._console is not None and self._console.isatty())

    def writable(self):
        return True

    def readable(self):
        return False

    @property
    def encoding(self):
        return getattr(self._log, "encoding", "utf-8")

    def fileno(self):
        # Only meaningful when a real console exists; the log file's fd
        # is the safest fallback for libs that insist on one.
        if self._console is not None:
            try:
                return self._console.fileno()
            except Exception:
                pass
        return self._log.fileno()


def _setup_frozen_logging():
    """ALWAYS write stdout/stderr to app.log. With no console attached
    (PyInstaller --noconsole OR pythonw.exe) the streams are None and the
    first print() would otherwise crash; with a console we tee to both so
    the Logs view in Settings never has blind spots."""
    import sys
    from pathlib import Path
    from platformdirs import user_data_dir
    log_dir = Path(user_data_dir("timescribe")) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    lp = log_dir / "app.log"
    try:                                   # keep one previous file; never grow without bound
        if lp.exists() and lp.stat().st_size > 5 * 1024 * 1024:
            old = log_dir / "app.log.1"
            if old.exists():
                old.unlink()
            lp.rename(old)
    except OSError:
        pass
    log_file = open(lp, "a", encoding="utf-8", buffering=1)
    sys.stdout = _Tee(log_file, sys.__stdout__)
    sys.stderr = _Tee(log_file, sys.__stderr__)
    from datetime import datetime
    print(f"\n===== app start {datetime.now().isoformat(timespec='seconds')} =====")


def _already_running() -> bool:
    """True if another TimeScribe instance is serving the dashboard."""
    import httpx
    port = appconfig.load().get("ui_port", 8770)
    try:
        r = httpx.get(f"http://127.0.0.1:{port}/api/status", timeout=2,
                      trust_env=False)
        return r.status_code == 200
    except Exception:
        return False


def main():
    _setup_frozen_logging()
    # 0. Single-instance guard: a second launch (startup shortcut + manual
    # click, say) would fail to bind the port and linger as a zombie tray
    # icon. Instead, hand off to the running instance and exit.
    if _already_running():
        print("[app] another instance is already running; asking it to show the dashboard")
        import httpx
        port = appconfig.load().get("ui_port", 8770)
        try:
            httpx.post(f"http://127.0.0.1:{port}/api/open-dashboard",
                       timeout=3, trust_env=False)
        except Exception:
            open_dashboard()   # fall back to opening one ourselves
        return
    # 1. Backend in a daemon thread
    t = threading.Thread(target=_run_server, daemon=True)
    t.start()

    # 2. Open dashboard on first launch
    threading.Timer(1.5, open_dashboard).start()

    # 2b. Make sure ActivityWatch is up (launch bundled/installed copy if not)
    def _ensure_aw():
        from timescribe import aw_manager
        result = aw_manager.ensure_running()
        print(f"[app] ActivityWatch: {result}")
    threading.Thread(target=_ensure_aw, daemon=True).start()

    # 2c. Local screenshot recorder thread. Idle until enabled in Settings;
    # captures stay on this machine and are never uploaded.
    try:
        from timescribe import screenshots as _shots
        _shots.start()
    except Exception as exc:
        print(f"[app] screenshot recorder not started: {exc}")

    # 3. Tray icon (created first so the scheduler can use it for toasts)
    icon = pystray.Icon(
        "timescribe",
        _make_icon_image(),
        "TimeScribe",
        menu=pystray.Menu(
            pystray.MenuItem("Open Dashboard", open_dashboard, default=True),
            pystray.MenuItem("Run Digest Now", lambda ic, it: threading.Thread(
                target=_digest_now, daemon=True).start()),
            pystray.MenuItem("Quit", lambda ic, it: ic.stop()),
        ),
    )

    # 4. Background scheduler with tray-notification callback
    from timescribe import scheduler
    def _notify(title, message):
        try:
            icon.notify(message, title)
        except Exception:
            pass
    scheduler.start(notify=_notify)

    icon.run()


def _digest_now():
    from datetime import date
    from timescribe import digest
    try:
        digest.run_digest(date.today())
    except Exception as exc:
        print(f"[app] manual digest failed: {exc!r}")


if __name__ == "__main__":
    main()
