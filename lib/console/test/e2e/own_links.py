# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through where the console's links out go:
on one told of another forge, repository and privacy notice (OWNED) the
board, the footer, the content pages, the palette and /privacy go there and
nothing goes to ours, before the scripts run and after; on one told nothing
(UNLINKED) they are ours.
"""
import asyncio
import json
import os
import re
import sys

from browser import API, CONSOLE, browser, check, failures, until

UNLINKED = os.environ.get("UNLINKED", "http://localhost:8082")
OWNED = os.environ.get("OWNED", "http://localhost:8083")
OURS = re.compile(r"https?://([\w.-]+\.)?(uzcode\.ai|clusterlean\.com)\b")
# What a user wrote in a package's text is theirs, whatever it links to.
WROTE = "https://uzcode.ai/docs"


async def main():
    async with browser(OWNED + "/") as (cdp, http):
        async def goto(url):
            await cdp("Page.navigate", url=url)
            await until(lambda: cdp.js("document.readyState"), "complete")
            await asyncio.sleep(0.3)

        hrefs = lambda: cdp.js("[...document.querySelectorAll('a[href]')].map(a => a.href)")
        footer = lambda: cdp.js("[...document.querySelectorAll('footer a')].map(a => [a.innerText, a.href]).filter(([t]) => /^(Privacy|Source)/.test(t))")

        for site, forge, repo, privacy in (
            (OWNED, "https://git.acme.example", "https://code.acme.example/it/uz", f"{API}/_services"),
            (UNLINKED, "https://git.clusterlean.com", "https://git.clusterlean.com/uzcode/uzcode", UNLINKED + "/privacy"),
        ):
            own = site == OWNED
            whose, their = ("theirs", "their") if own else ("ours", "our")
            host = repo.split("/")[2]
            want = [["Privacy", privacy], [f"Source on {host}", repo]]
            for path in ("/", "/why", "/docs", "/hosts", "/work?wp=WP-6", "/nope"):
                await goto(site + path)
                check(f"{path}: the footer's links are {whose}", await until(footer, want) == want, str(await footer()))
                if own:
                    left = [h for h in await hrefs() if OURS.match(h) and h != WROTE]
                    check(f"{path}: no link to ours", not left, str(left))
                    async with http.get(site + path) as r:
                        html = await r.text()
                    found = re.findall(r'(?:href|content)="([^"]*)"', html)
                    check(f"{path}: nor in the HTML as it's sent", not [h for h in found if OURS.match(h)], str(found))

            await goto(site + "/docs")
            check(f"the docs are in {their} repository", f"{repo}/src/branch/master/docs" in await hrefs(), str(await hrefs()))
            await cdp.js("window.open = (url) => { window.opened = url }")
            await cdp.js("document.querySelector('button[aria-label=\"Go to a page, or run a command\"]').click()")
            source = f"[...document.querySelectorAll('[role=option]')].find(o => o.innerText.includes({json.dumps('Source on ' + host)}))"
            check(f"the palette names {whose}", await until(lambda: cdp.js(f"!!{source}"), True))
            await cdp.js(f"{source}?.click()")
            check("and opens it", await until(lambda: cdp.js("window.opened"), repo) == repo, str(await cdp.js("window.opened")))

            # The board: a package's repository, its links, and what its text names.
            await goto(site + "/work?wp=WP-5")
            href = lambda kind: cdp.js(f"document.querySelector('[data-link={kind}] a')?.href ?? null")
            for kind, at in (("commit", "commit/17e48a25aabbccdd"), ("forgejo_issue", "issues/223")):
                there = f"{forge}/uzcode/uzcode/{at}"
                check(f"a package's {kind} is on {their} forge", await until(lambda: href(kind), there) == there, str(await href(kind)))
            await goto(site + "/work?wp=WP-6")
            named = lambda: cdp.js("[...document.querySelectorAll('[data-testid=body] a')].map(a => a.href)")
            there = f"{forge}/uzcode/uzcode/issues/259"
            check(f"an issue its text names is on {their} forge", await until(lambda: cdp.js(f"!!document.querySelector('[data-testid=body] a[href=\"{there}\"]')"), True), str(await named()))

            await goto(site + "/privacy")
            check(f"/privacy is {whose}", await until(lambda: cdp.js("location.href"), privacy) == privacy, await cdp.js("location.href"))
            # A page rendered with other links than its scripts have is one
            # React complains about, and leaves half of.
            broken = [c for c in cdp.console if "React error" in c or "hydrat" in c.lower()]
            check("the pages carry on from the HTML they came with", not broken, str(broken))
            check("the notice is ours only where nothing is set", await cdp.js("document.body.innerText.includes('Privacy notice for uzcode.ai')") != own)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
