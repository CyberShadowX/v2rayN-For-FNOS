"""One-shot native input, run as the desktop account. Text travels only on stdin."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from urllib.parse import quote, urlencode, urlsplit


def subscription_url(value: str) -> str:
    """Keep signed query strings byte-for-byte, including nested URL escapes."""
    error = "请输入一条完整的 HTTP 或 HTTPS 订阅链接"
    if not isinstance(value, str):
        raise ValueError(error)
    value = value.strip()
    if (len(value.encode()) > 4096 or not re.match(r"^https?://", value, re.I)
            or re.search(r"[\s\\\x00-\x1f\x7f-\x9f]", value)):
        raise ValueError(error)
    try:
        parts = urlsplit(value)
        if not parts.hostname or parts.username is not None or parts.port == 0:
            raise ValueError
    except ValueError:
        raise ValueError(error) from None
    return parts.scheme + value[value.index(":"):]


def _tool(*args: str) -> str:
    return subprocess.run(args, check=True, timeout=2, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True).stdout.strip()


def paste_text(content: bytes, *, main_window: bool) -> None:
    """Ordinary pastes must leave the selected field/dialog in focus."""
    if main_window:
        windows = _tool("xdotool", "search", "--onlyvisible", "--name", "v2rayN").splitlines()
        if not windows or not windows[0].isdigit():
            raise ValueError("No main window")
        _tool("xdotool", "windowactivate", "--sync", windows[0])
    active = _tool("xdotool", "getactivewindow")
    if not active.isdigit() or active == "0" or (main_window and active != windows[0]):
        raise ValueError("No active client window")
    # xclip normally forks and holds the selection indefinitely. Serve all X11
    # selection requests (including format probes) briefly, then relinquish it.
    owner = subprocess.Popen(
        ["timeout", "10s", "xclip", "-quiet", "-selection", "clipboard", "-in"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        with owner.stdin:
            owner.stdin.write(content)
        for _ in range(25):
            if owner.poll() is not None:
                raise RuntimeError("Clipboard unavailable")
            probe = subprocess.run(["xclip", "-selection", "clipboard", "-out"], timeout=1,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if probe.returncode == 0 and probe.stdout == content:
                break
            time.sleep(.02)
        else:
            raise RuntimeError("Clipboard not ready")
        if _tool("xdotool", "getactivewindow") != active:
            raise RuntimeError("Focus changed")
        _tool("xdotool", "key", "--clearmodifiers", "ctrl+v")
    except Exception:
        owner.terminate()
        owner.wait(timeout=1)
        raise


def _check_listener(pid: int, port: int) -> None:
    # A stale instance record must not hand a subscription to an unrelated
    # process which happened to reuse the old port after a desktop restart.
    address = f"0100007F:{port:04X}"
    with open("/proc/net/tcp", encoding="ascii") as table:
        sockets = {f"socket:[{row[9]}]" for row in map(str.split, table)
                   if len(row) > 9 and row[1] == address and row[3] == "0A"}
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            if os.readlink(fd) in sockets:
                return
        except FileNotFoundError:
            continue
    raise RuntimeError("Instance is not listening")


def send_clash_subscription(url: str, record: Path, pid: int) -> None:
    """Clash Verge Rev 2.5.10 native singleton IPC. Never follow redirects or proxies."""
    fd = os.open(record, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_size > 4096):
            raise ValueError("Invalid instance record")
        instance = json.loads(stream.read(4096))
    port, token = instance["port"], instance["token"]
    if type(port) is not int or not 1 <= port <= 65535 or not re.fullmatch("[0-9a-f]{64}", token):
        raise ValueError("Invalid instance metadata")
    link = "clash://install-config?url=" + quote(subscription_url(url), safe="")
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.connect()
        _check_listener(pid, port)
        connection.request("GET", "/commands/scheme?" + urlencode({"param": link}),
                           headers={"x-instance-token": token})
        response = connection.getresponse()
        if response.status != 200 or response.read(3) != b"ok":
            raise RuntimeError("Client not ready")
    finally:
        connection.close()


def main() -> None:
    mode = sys.argv[1]
    content = sys.stdin.buffer.read(1024 * 1024 + 1)
    if not content or len(content) > 1024 * 1024 or b"\0" in content:
        raise ValueError("Invalid desktop input")
    if mode == "clash-subscription":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from adapters.clash import APP_ID
        record = Path(os.environ["XDG_DATA_HOME"]) / APP_ID / "singleton-instance.json"
        pid = int(Path(os.environ["XAUTHORITY"]).with_name("gui.pid").read_text())
        send_clash_subscription(content.decode(), record, pid)
    elif mode in ("paste", "v2rayn-import"):
        paste_text(content, main_window=mode == "v2rayn-import")
    else:
        raise ValueError("Unknown desktop operation")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Do not expose request paths, instance tokens, or clipboard content.
        sys.exit(1)
