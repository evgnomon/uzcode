# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through stopping, starting and making a
workspace from the shells page (#84), against mock_api.py and the console
served on :8080 (scripts/e2e.sh runs all three).
"""
import asyncio
import sys

from browser import browser, check, failures, log, logged, until

URL = "http://localhost:8080/workspaces"


async def main():
    async with browser(URL, 9334) as (cdp, http):
        text = lambda: cdp.js("document.body.innerText")
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({s!r})"))
        click = lambda label: cdp.js(f"(() => {{ const b = document.querySelector(`[aria-label=\"{label}\"]`); b?.click(); return !!b; }})()")
        check("the list shows dev", await until(has("on box"), True))

        # Stop: the shell's button gives way to Start, and nothing says to run uz.
        check("dev has a Stop button", await click("Stop the workspace dev"))
        check("stopping goes to the host", await logged(http, "stop dev"))
        check("a stopped one says so", await until(has("Stopped. Start it for a shell."), True))
        check("and offers Start", await cdp.js("!!document.querySelector('[aria-label=\"Start the workspace dev\"]')"))
        check("no uz command on the page", "uz ws" not in await text())

        # Start: it says it's starting, and runs on a later look without a reload.
        check("Start starts it", await click("Start the workspace dev"))
        check("starting goes to the host", await logged(http, "start dev"))
        check("it says it's starting", await until(has("Starting on box"), True))
        check("it runs again by itself", await until(has("Starting on box"), False, 15) is False)

        # Make: the form has a free name and you as the user.
        await cdp.js("[...document.querySelectorAll('button')].find(b => b.innerText.trim() === 'New workspace')?.click()")
        name = lambda: cdp.js("document.querySelector('form[aria-label=\"New workspace\"] input')?.value")
        check("the new one is called dev-2", await until(name, "dev-2") == "dev-2", await name())
        user = await cdp.js("document.querySelectorAll('form[aria-label=\"New workspace\"] input')[1]?.value")
        check("you are t in it", user == "t", user)
        await cdp.js("[...document.querySelectorAll('form[aria-label=\"New workspace\"] button')].find(b => b.innerText.startsWith('Make'))?.click()")
        check("making goes to the host", await logged(http, "make dev-2 t"), str(await log(http)))
        check("dev-2 is listed", await until(has("dev-2"), True))
        check("and runs by itself", await until(lambda: cdp.js("[...document.querySelectorAll('button[title^=\"A shell in dev-2\"]')].length"), 1, 15) == 1)
    sys.exit(1 if failures else 0)


asyncio.run(main())
