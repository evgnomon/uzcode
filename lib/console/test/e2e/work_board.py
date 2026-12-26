# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through the work packages board (#223),
against mock_api.py and the console served on :8080 (scripts/e2e.sh runs
all three): the columns in priority order, a reorder, approving a
proposal with the sha256 of the body shown, answering a parked decision
with one of its options, reopening and accepting a review with its links
into the forge, accepting another, proposing a package, and none of the buttons for an
account that may only read.
"""
import asyncio
import hashlib
import json
import sys

from browser import browser, check, failures, log, logged, until

URL = "http://localhost:8080/work"
BODY = "Line one.\nLine two, with ünïcode."


async def main():
    async with browser(URL, 9336) as (cdp, http):
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({json.dumps(s)})"))
        exists = lambda sel: (lambda: cdp.js(f"!!document.querySelector({json.dumps(sel)})"))
        click = lambda sel: cdp.js(f"(() => {{ const b = document.querySelector({json.dumps(sel)}); b?.click(); return !!b; }})()")
        button = lambda text, within="document": cdp.js(
            f"(() => {{ const b = [...({within}).querySelectorAll('button')].find(b => b.innerText.trim() === {json.dumps(text)}); b?.click(); return !!b; }})()"
        )
        column = lambda state: cdp.js(f"[...document.querySelectorAll('[data-column={state}] [data-package]')].map(li => li.dataset.package)")

        async def goto(path):
            await cdp("Page.navigate", url=f"http://localhost:8080{path}")
            await asyncio.sleep(0.3)

        # The board: a column per state, the backlog first to go first.
        check("the board has its columns", await until(lambda: cdp.js("document.querySelectorAll('[data-column]').length"), 7) == 7)
        check("the backlog goes by priority", await until(lambda: column("backlog"), ["WP-2", "WP-3"]) == ["WP-2", "WP-3"], str(await column("backlog")))
        check("a drafted proposal is marked so", await until(exists("[data-column=proposal] [data-package=WP-1] [data-testid=drafted-mark]"), True))
        check("the menu has the board", await cdp.js("!!document.querySelector('nav[aria-label=Site] a[href=\"/work\"]')"))

        # Reorder: up past one with a higher priority takes one more.
        check("a package moves up", await click('[aria-label="Move WP-3 up"]'))
        check("as a new priority", await logged(http, "plan WP-3 6"), str(await log(http)))
        check("and the column reads so", await until(lambda: column("backlog"), ["WP-3", "WP-2"]) == ["WP-3", "WP-2"])

        # Approving: the body as shown, its sha256 pinned.
        await goto("/work?wp=WP-1")
        check("a proposal shows its body", await until(lambda: cdp.js("document.querySelector('[data-testid=body]')?.innerText"), BODY) == BODY)
        check("says it isn't approved", await until(has("Not approved yet"), True))
        check("says a model drafted it", await until(has("Drafted by a-model (openrouter) from its issues"), True))
        ready = "[...document.querySelectorAll('button')].some(b => b.innerText.trim() === 'Approve' && !b.disabled)"
        check("Approve is there once the body's sha256 is", await until(lambda: cdp.js(ready), True))
        check("Approve asks again", await button("Approve"))
        sha = hashlib.sha256(BODY.encode()).hexdigest()
        check("then approves it", await button("Approve WP-1 as it reads"))
        check("with the sha256 of the body shown", await logged(http, f"approve WP-1 {sha}"), str(await log(http)))
        check("it's in the backlog", await until(exists("[data-package=WP-1][data-state=backlog]"), True))
        check("approved by you", await until(has("Approved by t"), True))
        check("the log says so", await until(has("t approved it"), True))

        # A parked decision: the question and its options.
        await goto("/work?wp=WP-4")
        check("drive's question shows", await until(lambda: cdp.js("document.querySelector('[data-testid=question]')?.innerText"), "Which way?") == "Which way?")
        check("with its options", await button("Right", "document.querySelector('[aria-label=Options]')"))
        check("an option is the answer", await logged(http, "answer WP-4 Right"))
        check("back to the backlog", await until(exists("[data-package=WP-4][data-state=backlog]"), True))

        # A review: its summary and links, reopened with notes, then accepted.
        await goto("/work?wp=WP-5")
        check("the summary shows", await until(has("Did it all."), True))
        href = lambda kind: cdp.js(f"document.querySelector('[data-link={kind}] a')?.href ?? null")
        check("the commit opens in the forge", await href("commit") == "https://git.clusterlean.com/uzcode/uzcode/commit/17e48a25aabbccdd", await href("commit"))
        check("the issue opens in the forge", await href("forgejo_issue") == "https://git.clusterlean.com/uzcode/uzcode/issues/223")
        check("the session is named", await until(lambda: cdp.js("document.querySelector('[data-link=session]')?.innerText.includes('s-123')"), True))
        check("Reopen asks for notes", await button("Reopen…"))
        await cdp.js(
            "(() => { const t = document.querySelector('textarea[aria-label=\"What\\'s left\"]');"
            " Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, 'Tests too');"
            " t.dispatchEvent(new Event('input', { bubbles: true })); })()"
        )
        check("reopens with them", await button("Reopen WP-5"))
        check("the notes go along", await logged(http, "reopen WP-5 Tests too"), str(await log(http)))
        check("it's in progress again", await until(exists("[data-package=WP-5][data-state=in_progress]"), True))

        await goto("/work?wp=WP-7")
        check("another review offers Accept", await until(lambda: button("Accept", "document.querySelector('[aria-label=Review]') ?? document"), True))
        check("accepting goes to the API", await logged(http, "accept WP-7"))
        check("and it's done", await until(exists("[data-package=WP-7][data-state=done]"), True))
        check("the log says who accepted it", await until(has("t accepted it"), True))

        # Proposing: a form, then the new package's page.
        await goto("/work")
        check("Propose opens a form", await until(lambda: button("Propose a package"), True))
        form = 'form[aria-label="Propose a package"]'
        await until(exists(form), True)
        await cdp.js(
            f"(() => {{ const f = document.querySelector({json.dumps(form)}); const set = (el, v) => {{"
            " const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
            " Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };"
            " const [title, repo] = f.querySelectorAll('input'); set(title, 'A new one'); set(repo, 'uzcode/uzcode');"
            " set(f.querySelector('textarea'), 'Make it so.'); })()"
        )
        check("and proposes it", await button("Propose it", f"document.querySelector({json.dumps(form)})"))
        check("under your name", await logged(http, "propose A new one uzcode/uzcode"), str(await log(http)))
        check("on to its page", await until(exists("[data-package=WP-8][data-state=proposal]"), True))

        # Who may only read sees no buttons.
        async with http.post("http://localhost:8000/_permissions", json=["work.read"]) as r:
            check("the account may only read now", r.status == 204)
        await goto("/work?wp=WP-8")
        check("the package still shows", await until(exists("[data-package=WP-8]"), True))
        buttons = lambda: cdp.js("[...document.querySelectorAll('article button')].map(b => b.innerText.trim()).filter(Boolean)")
        check("but no Approve, Drop or priority", await buttons() == [], str(await buttons()))
        await goto("/work")
        await until(lambda: column("backlog"), ["WP-3", "WP-2", "WP-1", "WP-4"])
        check("no reordering", not await cdp.js("!!document.querySelector('[aria-label^=\"Move \"]')"))
        check("no proposing", not await cdp.js("[...document.querySelectorAll('button')].some(b => b.innerText.includes('Propose'))"))
        async with http.post("http://localhost:8000/_permissions", json=[]):
            pass
        await goto("/")
        await until(exists('nav[aria-label=Site] a[href="/account"]'), True)
        check("without work.read the menu has no board", not await cdp.js("!!document.querySelector('nav[aria-label=Site] a[href=\"/work\"]')"))
    sys.exit(1 if failures else 0)


asyncio.run(main())
