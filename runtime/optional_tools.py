"""Opt-in native tooling. No downloads or browser launches during discovery."""
from __future__ import annotations

import base64
import hashlib
import io
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from importlib import metadata
from pathlib import Path

AGENT_BROWSER_VERSION = "0.45.1"
# npm registry dist.integrity for the platform-specific archives, not the
# separate JavaScript package that normally installs them via postinstall.
INTEGRITY = {
    "linux-x64-gnu": "sha512-Qx8QtvN/t893L5IlOCPhM5N36k0687ER++Ha+z/80i7k9WiFbEwYM/uPbBuJIRntuoc6mHI5TSxeBNFm4RaQvA==",
    "linux-arm64-gnu": "sha512-9vX0bkQ/HbkJ5fkt/i2Yie2wM8uKZLE2jMn8PhhQwh/J8hTdSJu6yCmmmha2KJFHbefGtAfTu/AYk+8eN4T56A==",
    "darwin-arm64": "sha512-aXZ6WQx0vTf+vnxytm1B7ycprkcJ82NA8PzCXj9XisvhTeD0OqlJGMeKxgXXtEdZWY1/CI0oEUbMotcX4p2mfg==",
    "darwin-x64": "sha512-p8oXKsVm0upt1GrE0tWNouL4PtrBpW3GI0vfhzACjF8hDodB8kvEdDLj22OrolLUy+Gl0SskbbtAaKQ/hAWYJg==",
}
LIMIT = 48 * 1024 * 1024


def browser_platform() -> str | None:
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    os_name = platform.system().lower()
    if os_name == "linux" and platform.libc_ver()[0] != "glibc":
        return None
    name = f"{os_name}-{arch}" + ("-gnu" if os_name == "linux" else "")
    return name if name in INTEGRITY else None


def browser_binary() -> Path:
    return Path.home() / ".local" / "share" / "loopback" / "bin" / "agent-browser"


def find_browser() -> str | None:
    local = browser_binary()
    return shutil.which("agent-browser") or (str(local) if local.is_file() and os.access(local, os.X_OK) else None)


def find_cloudflared(home: Path | None = None) -> str | None:
    """Systemd user units may omit the installer's per-user binary directory."""
    local = (home or Path.home()) / ".local" / "bin" / "cloudflared"
    return shutil.which("cloudflared") or (str(local) if local.is_file() and os.access(local, os.X_OK) else None)


def install_one(blob: bytes, expected_integrity: str, member: str, dest: Path) -> Path:
    """Check the pinned archive and copy one regular member through an atomic replace."""
    if len(blob) > LIMIT or "sha512-" + base64.b64encode(hashlib.sha512(blob).digest()).decode() != expected_integrity:
        raise ValueError("agent-browser archive integrity failed")
    if dest.is_symlink() or dest.parent.is_symlink():
        raise ValueError("refusing to replace a linked destination")
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as archive:
            matches = [entry for entry in archive if entry.name == member]
            if len(matches) != 1 or not matches[0].isreg() or not 0 < matches[0].size <= LIMIT:
                raise ValueError("expected one regular executable in the verified package")
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as target:
                    tmp = Path(target.name)
                    with archive.extractfile(matches[0]) as source:
                        shutil.copyfileobj(source, target)
                    if target.tell() != matches[0].size:
                        raise ValueError("incomplete package member")
                    target.flush()
                    os.fsync(target.fileno())
                tmp.chmod(0o700)
                os.replace(tmp, dest)
            finally:
                if tmp:
                    tmp.unlink(missing_ok=True)
    except tarfile.TarError as exc:
        raise ValueError("invalid agent-browser archive") from exc
    return dest


def provision_browser() -> Path:
    target = browser_platform()
    if not target:
        raise ValueError("no pinned agent-browser package for this platform")
    if find_browser() or browser_binary().exists():
        raise ValueError("leaving the existing agent-browser installation untouched")
    package = f"cli-{target}"
    url = f"https://registry.npmjs.org/@agent-browser/{package}/-/{package}-{AGENT_BROWSER_VERSION}.tgz"
    with urllib.request.urlopen(url, timeout=100) as response:
        blob = response.read(LIMIT + 1)
    return install_one(blob, INTEGRITY[target], "package/bin/agent-browser", browser_binary())


def version(path: str | None) -> str | None:
    if path:
        try:
            run = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=3)
            match = re.search(r"\b\d+\.\d+(?:\.\d+){0,3}\b", run.stdout[:256]) if run.returncode == 0 else None
            return match[0] if match else None
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            pass
    return None


DOCUMENT_PACKAGES = ("python-docx", "openpyxl", "pypdf")


def document_packages() -> dict[str, str | None]:
    versions = {}
    for dist in DOCUMENT_PACKAGES:
        try:
            versions[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            versions[dist] = None
    return versions


def desktop_prerequisite(desktop) -> str | None:
    """Check static requirements without opening a connection to the display."""
    env = desktop.env
    if platform.system() != "Linux":
        return "Desktop automation requires Linux/X11."
    if env.get("WAYLAND_DISPLAY") or (env.get("XDG_SESSION_TYPE") or "").lower() == "wayland":
        return "Wayland session detected. Desktop automation requires X11."
    if not env.get("DISPLAY"):
        return "The service has no X11 DISPLAY."
    if not shutil.which("xdotool"):
        return "xdotool is missing."
    return None


def inspect_tools(ctx) -> dict:
    """Probe only local binary versions, package metadata and desktop display access."""
    from desktop import DesktopAdapter

    browser = getattr(ctx, "browser", None)
    desktop = getattr(ctx, "desktop", None) or DesktopAdapter()
    current = browser.status() if browser else {}
    path = current.get("executable") if browser else find_browser()
    display = desktop.status()
    policy = ctx.policy

    def allowed(kind):
        from policy import PolicyError
        try:
            getattr(policy, "check_" + kind)()
            policy.check_tool(kind + ("_open" if kind == "browser" else "_click"))
            return True
        except PolicyError:
            return False

    return {
        "platform": f"{platform.system()} {platform.machine()}",
        "browser": {"executable": path, "version": version(path), "package": browser_platform(),
                    "permission": allowed("browser"), "last_verification": current.get("functional"),
                    "engine": os.getenv("AGENT_BROWSER_EXECUTABLE_PATH") or shutil.which("chromium") or shutil.which("google-chrome")},
        "desktop": {"executable": display.get("xdotool"), "version": version(display.get("xdotool")),
                    "permission": allowed("desktop"), "session": display["x11"]["state"],
                    "available": display["available"], "reason": display["reason"],
                    "screenshot": display["operations"]["screenshot"]["ready"]},
        "documents": document_packages(),
    }
