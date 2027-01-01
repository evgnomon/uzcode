# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through the documents packages hand in,
against mock_api.py and the console served beside it (scripts/e2e.sh runs
all three): from the board to the page of a report with its pictures, its
table and its files; nothing hidden in it runs, and a tag, a comment and a
picture from elsewhere show as what they are; an older delivery as it was; and
an account that may not read packages gets none of it.
"""
import asyncio
import json
import sys

from browser import API, CONSOLE, browser, check, failures, log, until


async def main():
    async with browser(CONSOLE + "/work") as (cdp, http):
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({json.dumps(s)})"))
        exists = lambda sel: (lambda: cdp.js(f"!!document.querySelector({json.dumps(sel)})"))
        click = lambda sel: cdp.js(f"(() => {{ const b = document.querySelector({json.dumps(sel)}); b?.click(); return !!b; }})()")
        at = lambda: cdp.js("location.pathname + location.search")
        drawn = lambda alt: (lambda: cdp.js(f"(i => !!i && i.complete && i.naturalWidth)(document.querySelector('.document img[alt={json.dumps(alt)}]'))"))

        link = "[data-package=WP-7] [data-testid=document]"
        check("a package that handed in a document links to it on the board", await until(exists(link), True))
        check("and no other does", await cdp.js("document.querySelectorAll('[data-testid=document]').length") == 1)
        await click(link)
        check("it's a page of its own", await until(at, "/work?wp=WP-7&doc=2") == "/work?wp=WP-7&doc=2", await at())
        check("with the title as a heading", await until(lambda: cdp.js("document.querySelector('.document h1')?.innerText"), "What we found") == "What we found")
        check("and in the tab", (await cdp.js("document.title")).startswith("What we found"), await cdp.js("document.title"))
        check("its picture shows", await until(drawn("The chart"), 4) == 4, str(await drawn("The chart")()))
        check("a drawing too", await until(drawn("Drawn"), 8) == 8)
        check("its table is one", await cdp.js("document.querySelector('.document td')?.innerText") == "one")
        check("its bold is bold", await cdp.js("document.querySelector('.document strong')?.innerText") == "It works.")
        check("a link in it finds its place", await cdp.js(
            "(a => !!document.getElementById(a.hash.slice(1))?.matches('h2'))([...document.querySelectorAll('.document a')].find(a => a.innerText === 'the numbers'))"))
        runs = await cdp.js("[...document.querySelectorAll('.document a')].find(a => a.innerText === 'the runs')?.href")
        check("and one to a file goes to the API", runs == f"{API}/work/WP-7/documents/2/files/data/runs.html", str(runs))
        check("its files are listed", await cdp.js("document.querySelectorAll('[data-file]').length") == 3)

        await asyncio.sleep(0.5)
        check("nothing hidden in it ran", await cdp.js("window.pwned === undefined"))
        check("its page has no script, handler or frame of the document's", await cdp.js(
            "!document.querySelector('.document :is(script, iframe, object, embed, form, style, [onerror], [style*=url])')"))
        check("a tag shows as the text it is", await has("<script>window.pwned = 1</script>")())
        check("and so does a comment", await has("<!-- a hidden word -->")())
        check("a javascript: link leads nowhere", await cdp.js("document.querySelectorAll('a[href^=javascript]').length") == 0 and await has("Click me")())
        check("a picture from elsewhere is a link, and isn't fetched", await cdp.js(
            "[...document.querySelectorAll('.document a')].find(a => a.innerText === 'From elsewhere')?.href") == "https://example.com/spy.png"
            and await cdp.js("performance.getEntriesByType('resource').every(r => !r.name.includes('example.com'))"))

        # Opened on its own, a file is kept, never a page here.
        await cdp("Page.setDownloadBehavior", behavior="deny")
        await click("[data-file='data/runs.html'] a")
        await asyncio.sleep(0.5)
        check("a file with a script is no page", await at() == "/work?wp=WP-7&doc=2" and await cdp.js("window.pwned === undefined"), await at())
        await cdp.shot()

        await click("nav[aria-label=Deliveries] a")
        check("the first delivery is there as it was", await until(has("Not much yet."), True) and await at() == "/work?wp=WP-7&doc=1", await at())
        check("and says there's a later one", await has("Document 2 is the latest.")())
        await cdp("Page.navigate", url=CONSOLE + "/work?wp=WP-7")
        listed = lambda: cdp.js("[...document.querySelectorAll('section[aria-label=Documents] a')].map(a => a.innerText.trim())")
        check("the package's page lists them, the latest first", await until(listed, ["What we found", "A first look"]) == ["What we found", "A first look"], str(await listed()))

        # Someone who may not read packages.
        async with http.post(f"{API}/_permissions", json=[]) as r:
            check("the account loses work.read", r.status == 204)
        before = len(await log(http))
        await cdp("Page.navigate", url=CONSOLE + "/work?wp=WP-7&doc=2")
        check("without access there's no document", await until(exists("[data-missing='work.read']"), True) and not await exists(".document")(),
              await cdp.js("document.body.innerText.slice(0, 400)"))
        check("nor any of its words or pictures", not await has("It works.")() and not [l for l in (await log(http))[before:] if l.startswith("file")])
        async with http.get(f"{API}/work/WP-7/documents/2/files/images/a%20chart.png") as r:
            check("nor its picture by its address", r.status == 403, str(r.status))
        async with http.post(f"{API}/_permissions", json=["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"]) as r:
            pass
    sys.exit(1 if failures else 0)


asyncio.run(main())
