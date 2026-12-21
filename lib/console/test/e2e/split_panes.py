# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through splitting a console shell (#2),
against mock_api.py and the console served on :8080 (scripts/e2e.sh runs
all three). Needs aiohttp and Playwright's headless Chromium, or CHROME.
"""
import asyncio
import base64
import glob
import json
import os
import subprocess
import sys
import tempfile

import aiohttp

CHROME = os.environ.get("CHROME") or sorted(
    glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/*/chrome-headless-shell"))
)[-1]
URL = "http://localhost:8080/workspaces?host=h-1&ws=dev"
CTRL, SHIFT = 2, 8
failures = []


def check(what, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + what + (f" ({detail})" if detail else ""))
    if not ok:
        failures.append(what)


class Cdp:
    def __init__(self, ws):
        self.ws, self.n, self.waiting, self.console = ws, 0, {}, []

    async def pump(self):
        async for msg in self.ws:
            m = json.loads(msg.data)
            if "id" in m and m["id"] in self.waiting:
                self.waiting.pop(m["id"]).set_result(m)
            elif m.get("method") == "Runtime.consoleAPICalled":
                self.console.append(" ".join(str(a.get("value", a.get("description", ""))) for a in m["params"]["args"]))
            elif m.get("method") == "Runtime.exceptionThrown":
                self.console.append("EXC " + json.dumps(m["params"]["exceptionDetails"])[:400])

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
        vk = {"KeyO": 79, "KeyE": 69, "BracketLeft": 219, "BracketRight": 221, "Enter": 13}.get(code, 0)
        base = dict(code=code, key=key, modifiers=mods, windowsVirtualKeyCode=vk)
        await self("Input.dispatchKeyEvent", type="keyDown" if text is None else "keyDown", **base, **({"text": text} if text else {}))
        await self("Input.dispatchKeyEvent", type="keyUp", **base)

    async def type(self, s):
        await self("Input.insertText", text=s)


async def log(http):
    async with http.get("http://localhost:8000/_log") as r:
        return await r.json()


async def until(fn, want, timeout=10):
    for _ in range(int(timeout * 10)):
        got = await fn()
        if got == want:
            return got
        await asyncio.sleep(0.1)
    return got


async def main():
    prof = tempfile.mkdtemp()
    chrome = subprocess.Popen(
        [CHROME, "--remote-debugging-port=9333", f"--user-data-dir={prof}", "--enable-unsafe-swiftshader", "--use-angle=swiftshader", "--window-size=1400,900", "about:blank"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        async with aiohttp.ClientSession() as http:
            for _ in range(50):
                try:
                    async with http.get("http://127.0.0.1:9333/json/list") as r:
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
                await cdp("Network.setCookie", name="uz_session", value="x", domain="localhost", path="/")
                await cdp("Page.enable")
                await cdp("Page.navigate", url=URL)
                panes = lambda: cdp.js("document.querySelectorAll('.pane').length")
                check("one pane at first", await until(panes, 1) == 1)
                await asyncio.sleep(3)
                lg = await log(http)
                check("the first pane's shell opened", any(l.startswith("open t1") for l in lg), str(lg[:4]))
                note = await cdp.js("document.body.innerText.includes('Loading the terminal')")
                check("the terminal loaded", not note)
                # Focus the terminal, then split right with the keys.
                await cdp("Input.dispatchMouseEvent", type="mousePressed", x=700, y=450, button="left", clickCount=1)
                await cdp("Input.dispatchMouseEvent", type="mouseReleased", x=700, y=450, button="left", clickCount=1)
                await cdp.key("KeyO", "O", CTRL | SHIFT)
                check("Ctrl+Shift+O splits right", await until(panes, 2) == 2)
                check("the split is side by side", await cdp.js("!!document.querySelector('.pane-split.is-vertical')"))
                await asyncio.sleep(2)
                lg = await log(http)
                check("the new pane has its own ticket and shell", any(l.startswith("open t2") for l in lg), str([l for l in lg if l.startswith(("ticket", "open"))]))
                check("O never reached a shell", not any(l.startswith("input") and ("O" in l or "\\x0f" in l) for l in lg), str([l for l in lg if l.startswith("input")]))
                active = lambda: cdp.js("document.querySelector('.pane.is-active')?.dataset.paneId")
                check("the new pane is in front", await active() == "2")
                await cdp.key("KeyE", "E", CTRL | SHIFT)
                check("Ctrl+Shift+E splits down", await until(panes, 3) == 3)
                check("the split is one above the other", await cdp.js("!!document.querySelector('.pane-split.is-horizontal')"))
                await asyncio.sleep(2)
                await cdp.key("BracketLeft", "{", CTRL | SHIFT)
                check("Ctrl+Shift+[ goes to the previous pane", await until(active, "2") == "2", await active())
                await cdp.key("BracketRight", "}", CTRL | SHIFT)
                check("Ctrl+Shift+] goes to the next pane", await until(active, "3") == "3", await active())
                # Typing goes to the pane in front's own shell.
                await cdp.type("echo hi")
                await cdp.key("Enter", "Enter", 0, "\r")
                await asyncio.sleep(1)
                lg = await log(http)
                check("typing goes to the pane in front", any(l.startswith("input t3") for l in lg), str([l for l in lg if l.startswith("input")]))
                # The right-click menu splits too.
                await cdp("Input.dispatchMouseEvent", type="mousePressed", x=300, y=450, button="right", clickCount=1)
                await cdp("Input.dispatchMouseEvent", type="mouseReleased", x=300, y=450, button="right", clickCount=1)
                await asyncio.sleep(0.3)
                items = await cdp.js("[...document.querySelectorAll('.pane-context-menu:not([hidden]) .pane-context-menu-item')].map(b => b.innerText.replace(/\\n/g,' '))")
                check("the menu offers splits with their keys", bool(items) and any("Split Right" in i and "Ctrl+Shift+O" in i for i in items), str(items))
                await cdp.js("[...document.querySelectorAll('.pane-context-menu-item')].find(b => b.innerText.startsWith('Split Down'))?.click()")
                check("the menu's Split Down splits", await until(panes, 4) == 4)
                await asyncio.sleep(2)
                # Exiting a pane's shell closes that pane.
                front = await active()
                await cdp.type("exit")
                await cdp.key("Enter", "Enter", 0, "\r")
                check("exiting a shell closes its pane", await until(panes, 3) == 3, front)
                check("no 'over' note left behind", not await cdp.js("document.body.innerText.includes('The connection dropped')"))
                lg = await log(http)
                opens = sum(1 for l in lg if l.startswith("open"))
                check("each pane opened one shell", opens == 4, str(opens))
                print("\n".join("console: " + c for c in cdp.console[-15:]))
                if os.environ.get("SHOT"):
                    shot = await cdp("Page.captureScreenshot", format="png")
                    with open(os.environ["SHOT"], "wb") as f:
                        f.write(base64.b64decode(shot["data"]))
                pump.cancel()
    finally:
        chrome.kill()
    sys.exit(1 if failures else 0)


asyncio.run(main())
