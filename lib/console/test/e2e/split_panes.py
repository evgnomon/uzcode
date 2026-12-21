# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through splitting a console shell (#2),
against mock_api.py and the console served on :8080 (scripts/e2e.sh runs
all three). Needs aiohttp and Playwright's headless Chromium, or CHROME.
"""
import asyncio
import sys

from browser import browser, check, failures, log, until

URL = "http://localhost:8080/workspaces?host=h-1&ws=dev"
CTRL, SHIFT = 2, 8


async def main():
    async with browser(URL, 9333) as (cdp, http):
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
    sys.exit(1 if failures else 0)


asyncio.run(main())
