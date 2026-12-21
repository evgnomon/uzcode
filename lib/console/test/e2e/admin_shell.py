# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through opening an admin shell on a
bastion from the shells page (#85), against mock_api.py and the console
served on :8080 (scripts/e2e.sh runs all three).
"""
import asyncio
import sys

from browser import browser, check, failures, log, until

URL = "http://localhost:8080/workspaces"


async def main():
    async with browser(URL, 9335) as (cdp, http):
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({s!r})"))
        check("the bastion is offered", await until(has("on gate, recorded"), True))
        clicked = await cdp.js("(() => { const b = document.querySelector('button[title^=\"An admin shell on gate\"]'); b?.click(); return !!b; })()")
        check("its button opens an admin shell", clicked)
        await asyncio.sleep(3)
        lg = await log(http)
        tickets = [l for l in lg if l.startswith("admin ticket")]
        check("the ticket is the bastion's admin shell's", len(tickets) == 1 and tickets[0].endswith(" b-1"), str(tickets))
        name = tickets[0].split()[2] if tickets else "?"
        check("the shell opened on it", f"open {name}" in lg, str(lg[-6:]))
        check("the tab says admin on gate", await until(lambda: cdp.js("document.querySelector('nav[aria-label=\"Your shells\"]')?.innerText.includes('admin\\ngate')"), True), await cdp.js("document.querySelector('nav[aria-label=\"Your shells\"]')?.innerText"))
        url = await cdp.js("location.search")
        check("the address names it, so a reload opens it again", url == "?host=b-1&ws=%40admin", url)
        check("no uz command on the page", "uz " not in await cdp.js("document.body.innerText"))
    sys.exit(1 if failures else 0)


asyncio.run(main())
