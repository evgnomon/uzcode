# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
What the browser tests share: headless Chromium driven over CDP, logged in
to the console at CONSOLE against mock_api.py at API (scripts/e2e.sh picks
the ports, others for each run). Needs aiohttp and Playwright's headless
Chromium, or CHROME.
"""
import asyncio
import base64
import contextlib
import ctypes
import glob
import json
import os
import shutil
import signal
import subprocess
import tempfile

import aiohttp

CHROME = os.environ.get("CHROME") or sorted(
    glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"))
)[-1]
CONSOLE = os.environ.get("CONSOLE", "http://localhost:8080")
API = os.environ.get("API", "http://localhost:8000")
LIBC = ctypes.CDLL(None)
PR_SET_PDEATHSIG = 1
failures = []


def check(what, ok, detail=""):
    """Says whether `what` holds, with `detail`; a function there is only
    called when it doesn't, for a long story like a host's log."""
    if callable(detail):
        detail = "" if ok else detail()
    print(("ok   " if ok else "FAIL ") + what + (f" ({detail})" if detail else ""))
    if not ok:
        failures.append(what)


class Cdp:
    def __init__(self, ws):
        self.ws, self.n, self.waiting, self.console = ws, 0, {}, []
        self.dialogs = []
        self.drags = asyncio.Queue()

    async def pump(self):
        async for msg in self.ws:
            if msg.type != aiohttp.WSMsgType.TEXT:
                continue
            m = json.loads(msg.data)
            if "id" in m and m["id"] in self.waiting:
                # An answer after its call gave up waiting is dropped, not
                # the end of the pump (and of every answer after it).
                fut = self.waiting.pop(m["id"])
                if not fut.done():
                    fut.set_result(m)
            elif m.get("method") == "Runtime.consoleAPICalled":
                self.console.append(" ".join(str(a.get("value", a.get("description", ""))) for a in m["params"]["args"]))
            elif m.get("method") == "Page.javascriptDialogOpening" and m["params"].get("type") == "beforeunload":
                # "Leave the page?": yes, as someone moving on would.
                self.dialogs.append("beforeunload")
                asyncio.ensure_future(self("Page.handleJavaScriptDialog", accept=True))
            elif m.get("method") == "Input.dragIntercepted":
                self.drags.put_nowait(m["params"]["data"])
            elif m.get("method") == "Runtime.exceptionThrown":
                d = m["params"]["exceptionDetails"]
                said = (d.get("exception") or {}).get("description") or d.get("text", "")
                self.console.append(f"EXC {said[:1500]} at {d.get('url', '')}:{d.get('lineNumber')}:{d.get('columnNumber')}")

    async def __call__(self, method, **params):
        self.n += 1
        fut = asyncio.get_running_loop().create_future()
        self.waiting[self.n] = fut
        await self.ws.send_str(json.dumps({"id": self.n, "method": method, "params": params}))
        m = await asyncio.wait_for(fut, 20)
        if "error" in m:
            raise RuntimeError(f"{method}: {m['error']}")
        return m["result"]

    async def js(self, expr):
        r = await self("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        return r["result"].get("value")

    async def key(self, code, key, mods=0, text=None):
        vk = {"KeyO": 79, "KeyE": 69, "BracketLeft": 219, "BracketRight": 221, "Enter": 13, "ArrowDown": 40, "Escape": 27}.get(code, 0)
        base = dict(code=code, key=key, modifiers=mods, windowsVirtualKeyCode=vk)
        await self("Input.dispatchKeyEvent", type="keyDown" if text is None else "keyDown", **base, **({"text": text} if text else {}))
        await self("Input.dispatchKeyEvent", type="keyUp", **base)

    async def mouse(self, kind, x, y, clickCount=1):
        await self("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", buttons=0 if kind == "mouseReleased" else 1, clickCount=clickCount)

    async def pick_up(self, x, y):
        """Starts dragging what's at x, y with the mouse; what it carries,
        for `carry` and `let_go`."""
        await self("Input.setInterceptDrags", enabled=True)
        await self.mouse("mousePressed", x, y)
        await self.mouse("mouseMoved", x + 5, y + 5)
        await self.mouse("mouseMoved", x + 10, y + 10)
        return await asyncio.wait_for(self.drags.get(), 5)

    async def carry(self, data, x, y):
        await self("Input.dispatchDragEvent", type="dragEnter", x=x, y=y, data=data)
        await self("Input.dispatchDragEvent", type="dragOver", x=x, y=y, data=data)

    async def let_go(self, data, x, y):
        await self("Input.dispatchDragEvent", type="drop", x=x, y=y, data=data)
        await self.mouse("mouseReleased", x, y)
        await self("Input.setInterceptDrags", enabled=False)

    async def type(self, s):
        await self("Input.insertText", text=s)

    async def shot(self):
        """A screenshot to $SHOT, when it is set."""
        if os.environ.get("SHOT"):
            shot = await self("Page.captureScreenshot", format="png")
            with open(os.environ["SHOT"], "wb") as f:
                f.write(base64.b64decode(shot["data"]))


async def log(http):
    async with http.get(f"{API}/_log") as r:
        return await r.json()


async def logged(http, line, timeout=5):
    """Whether the mock API logs `line` within `timeout` seconds."""
    for _ in range(int(timeout * 10)):
        if line in await log(http):
            return True
        await asyncio.sleep(0.1)
    return False


async def until(fn, want, timeout=10):
    for _ in range(int(timeout * 10)):
        got = await fn()
        if got == want:
            return got
        await asyncio.sleep(0.1)
    return got


def ends_with_us():
    """Has the process about to start die when the test does, even when
    the test is killed and can't say so."""
    LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL)


async def debugging(chrome, profile):
    """Where Chromium answers CDP: it picks a free port itself, and leaves
    it in its profile."""
    for _ in range(150):
        with contextlib.suppress(FileNotFoundError):
            with open(os.path.join(profile, "DevToolsActivePort")) as f:
                # The port, a newline, then the browser's own path.
                port, end, _ = f.read().partition("\n")
            if end:
                return f"http://127.0.0.1:{port}"
        if chrome.poll() is not None:
            break
        await asyncio.sleep(0.2)
    raise RuntimeError(f"Chromium didn't start (exit status {chrome.poll()})")


@contextlib.asynccontextmanager
async def browser(url, cookie=True):
    """A page on `url` in a fresh profile: (cdp, http). Logged in to the
    mock API with a session cookie, unless `cookie` is False."""
    prof = tempfile.mkdtemp()
    # SwiftShader is for WebGL2, which the shells' restty draws with. Pages
    # are rastered on the CPU all the same: rastered through SwiftShader, a
    # status dot's 2 s breath (animate-ring) kept its 16 threads busy, ten
    # cores' worth, and the page answered nothing (#256).
    chrome = subprocess.Popen(
        [CHROME, "--remote-debugging-port=0", f"--user-data-dir={prof}", "--enable-unsafe-swiftshader", "--use-angle=swiftshader",
         "--disable-gpu-rasterization", "--window-size=1400,900", "about:blank"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=ends_with_us,
    )
    try:
        at = await debugging(chrome, prof)
        async with aiohttp.ClientSession() as http:
            for _ in range(50):
                try:
                    async with http.get(f"{at}/json/list") as r:
                        pages = [p for p in await r.json() if p["type"] == "page"]
                        if pages:
                            break
                except aiohttp.ClientError:
                    pass
                await asyncio.sleep(0.2)
            async with http.ws_connect(pages[0]["webSocketDebuggerUrl"], max_msg_size=0) as ws:
                cdp = Cdp(ws)
                pump = asyncio.create_task(cdp.pump())
                await cdp("Runtime.enable")
                await cdp("Network.enable")
                if cookie:
                    await cdp("Network.setCookie", name="uz_session", value="x", domain="localhost", path="/")
                await cdp("Page.enable")
                await cdp("Page.navigate", url=url)
                try:
                    yield cdp, http
                finally:
                    print("\n".join("console: " + c for c in cdp.console[-15:]))
                    await cdp.shot()
                    pump.cancel()
    finally:
        chrome.kill()
        chrome.wait()
        shutil.rmtree(prof, ignore_errors=True)
