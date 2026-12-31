# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through what the console says about
paying (ADR-0007): it names no price, so "Services" (the menu, the "p" key
and the palette) and /pricing go to the page the console is told of, and
aren't there on one that isn't told (:8082); the account page says how the
membership stands, in its trial, paid and ended, without an amount. Then
IAM's membership page (lib/iam), served by mock_api.py: with paying on it
shows the amount Stripe has, with paying off none.
"""
import asyncio
import json
import re
import sys

from browser import browser, check, failures, until

CONSOLE, UNLINKED, API = "http://localhost:8080", "http://localhost:8082", "http://localhost:8000"
SERVICES = f"{API}/_services"
MONEY = re.compile(r"[€£]|\$\d|\bEUR\b")


async def main():
    async with browser(CONSOLE + "/", 9337) as (cdp, http):
        text = lambda: cdp.js("document.body.innerText")
        where = lambda: cdp.js("location.href")
        menu = "nav[aria-label=Site] a"
        links = lambda: cdp.js(f"[...document.querySelectorAll('{menu}')].filter(a => a.textContent.startsWith('Services')).map(a => a.href)")
        palette = "[role=dialog][aria-label='Command palette']"

        async def goto(url):
            await cdp("Page.navigate", url=url)
            await until(lambda: cdp.js("document.readyState"), "complete")
            await asyncio.sleep(0.3)

        async def member(state, until_=None, price=None):
            async with http.post(f"{API}/_membership", json={"state": state, "until": until_, "price": price}) as r:
                assert r.status == 204

        async def in_palette():
            await cdp.js("document.querySelector('button[aria-label=\"Go to a page, or run a command\"]').click()")
            await until(lambda: cdp.js(f"!!document.querySelector(\"{palette}\")"), True)
            return await cdp.js(f"[...document.querySelectorAll(\"{palette} [role=option]\")].some(o => o.innerText.includes('Services'))")

        # A console told where services are offered.
        check("the menu goes to services", await until(links, [SERVICES]) == [SERVICES], str(await links()))
        check("and so does the palette", await in_palette())
        await cdp.key("Escape", "Escape")
        await cdp.key("KeyP", "p", text="p")
        check('and the "p" key', await until(where, SERVICES) == SERVICES, await where())
        await goto(CONSOLE + "/pricing")
        check("an old link to the prices lands there too", await where() == SERVICES, await where())

        # One that isn't.
        await goto(UNLINKED + "/")
        check("without the setting the menu has the pages", await until(lambda: cdp.js(f"document.querySelectorAll('{menu}').length > 3"), True))
        check("and no services", await links() == [] and not await in_palette(), str(await links()))
        await cdp.key("Escape", "Escape")
        await cdp.key("KeyP", "p", text="p")
        await asyncio.sleep(0.3)
        check('nor does "p" go anywhere', await where() == UNLINKED + "/", await where())
        await goto(UNLINKED + "/pricing")
        check("and /pricing isn't a page", await cdp.js("document.title.startsWith('Not found')"), await cdp.js("document.title"))

        # No page names a price of the platform's.
        for path in ("/", "/why", "/docs"):
            await goto(CONSOLE + path)
            said = (await text()).replace("A $5 VPS", "")
            check(f"{path} says what uzcode is, with no price", not MONEY.search(said) and (path == "/docs" or "open source platform" in said))

        # The account page, whatever the membership.
        upgrade = lambda: cdp.js("document.querySelector('[data-testid=upgrade]')?.href ?? null")
        for state, until_, says in (
            ("trial", "2099-01-01T00:00:00Z", "January 1, 2099"),
            ("paid", "2099-01-01T00:00:00Z", "Paid to January 1, 2099"),
            ("none", "2020-01-01T00:00:00Z", "Hosts, groups and workspaces come with a membership."),
        ):
            await member(state, until_)
            await goto(CONSOLE + "/account")
            card = lambda: cdp.js(f"document.querySelector('[data-membership={state}]')?.innerText ?? ''")
            await until(lambda: cdp.js(f"!!document.querySelector('[data-membership={state}]')"), True)
            said = await card()
            check(f"the account page, {state}: says so, with no amount", says in said and not MONEY.search(said), said)
            to = await cdp.js(f"document.querySelector('[data-membership={state}] a')?.href")
            check("and links to the membership page", to == f"{API}/auth/membership?next=%2Faccount", str(to))
            check("the button to become a member is there when there's one to become", (await upgrade() is None) == (state == "paid"))

        # IAM's membership page.
        shown = lambda: cdp.js("(() => { const p = document.querySelector('#membership .price');"
                               " return p && !p.hidden && p.checkVisibility() ? p.innerText.trim() : null; })()")
        ready = lambda: cdp.js("document.querySelector('#membership')?.hidden === false")
        await member("none", "2020-01-01T00:00:00Z")
        await goto(API + "/membership")
        check("IAM without paying shows its membership page", await until(ready, True))
        check("with no amount", await shown() is None and not MONEY.search(await text()), await text())
        for price, want in (
            ({"amount": 700, "currency": "EUR", "interval": "month", "every": 1}, "€7 a month, per person"),
            ({"amount": 1250, "currency": "USD", "interval": "month", "every": 3}, "$12.50 every 3 months, per person"),
            ({"amount": 900, "currency": "JPY", "interval": "year", "every": 1}, "¥900 a year, per person"),
        ):
            await member("none", "2020-01-01T00:00:00Z", price)
            await goto(API + "/membership")
            check(f"with paying on it says {want}", await until(shown, want) == want, json.dumps(await shown()))
        check("and how to pay", await cdp.js("!document.querySelector('#pay').hidden"))
        await member("waived")
    sys.exit(1 if failures else 0)


asyncio.run(main())
