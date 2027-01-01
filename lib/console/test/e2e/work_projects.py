# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)
"""
Drives headless Chromium over CDP through the work packages by the result
they're for, against mock_api.py and the console scripts/e2e.sh serves
(scripts/e2e.sh runs all three): a project with why it's next, a part under
its whole, the states and the project picked, a blocked package's page that
starts with its blockers, a blocker approved from there, a package approved
with its part in one go, and a proposal of more than 120 words refused. The columns are work_board.py's.
"""
import asyncio
import hashlib
import json
import sys

from browser import API, CONSOLE, browser, check, failures, log, logged, until

URL = f"{CONSOLE}/work"
BODY = "Line one.\nLine two, with ünïcode."


async def main():
    async with browser(URL) as (cdp, http):
        has = lambda s: (lambda: cdp.js(f"document.body.innerText.includes({json.dumps(s)})"))
        exists = lambda sel: (lambda: cdp.js(f"!!document.querySelector({json.dumps(sel)})"))
        said = lambda sel: (lambda: cdp.js(f"document.querySelector({json.dumps(sel)})?.innerText ?? null"))
        button = lambda text, within="document": cdp.js(
            f"(() => {{ const b = [...({within}).querySelectorAll('button')].find(b => b.innerText.trim() === {json.dumps(text)}); b?.click(); return !!b; }})()"
        )
        fill = lambda sel, text: cdp.js(
            f"(() => {{ const t = document.querySelector({json.dumps(sel)}); if (!t) return false;"
            f" Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(t, {json.dumps(text)});"
            " t.dispatchEvent(new Event('input', { bubbles: true })); return true; })()"
        )
        form = 'form[aria-label="Propose a package"]'
        sha = hashlib.sha256(BODY.encode()).hexdigest()

        async def goto(path):
            await cdp("Page.navigate", url=CONSOLE + path)
            await asyncio.sleep(0.3)

        async def at_mock(route, body=None):
            async with http.post(f"{API}/{route}", json=body) as r:
                check(f"the mock takes {route}", r.status == 204)

        await at_mock("_permissions", ["work.read", "work.propose", "work.approve", "work.plan", "work.answer", "work.accept"])

        # The board by result: the project, why it's next, and a part under
        # its whole.
        await at_mock("_board")
        await at_mock("_group", {"project": ["WP-1", "WP-2", "WP-3"], "part_of": {"WP-3": "WP-2"}, "blocks": {"WP-1": "WP-2"}})
        await goto("/work")
        project = lambda: cdp.js("(() => { const p = document.querySelector('[data-project]'); return p && [p.dataset.project, p.querySelector('h2')?.innerText, p.querySelector('[data-testid=why]').innerText]; })()")
        want = ["P-1", "P-1Pages load fast", "score 7: priority 5, 2 days waited"]
        check("the board goes by result, and says why", await until(project, want) == want, str(await project()))
        rows = lambda: cdp.js("[...document.querySelectorAll('[data-project=P-1] [data-package]')].map(p => p.dataset.package)")
        check("a part is under its whole", await rows() == ["WP-1", "WP-2", "WP-3"], str(await rows()))
        check("what waits says for which", await until(said("[data-package=WP-2] [data-testid=blocked]"), "after WP-1, WP-3") == "after WP-1, WP-3")
        # What's done or dropped shows only when its state is picked, and a
        # project alone when it is; the address keeps both.
        show = lambda state: cdp.js(f"(() => {{ const b = document.querySelector('button[data-show={state}]'); b?.click(); return b?.getAttribute('aria-pressed'); }})()")
        listed = lambda: cdp.js("[...document.querySelectorAll('[data-project] [data-package]')].map(p => p.dataset.package).sort()")
        where = lambda: cdp.js("location.pathname + location.search")
        pick = lambda project: cdp.js(
            "(() => { const s = document.querySelector('select[aria-label=Project]');"
            f" Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, {json.dumps(project)});"
            " s.dispatchEvent(new Event('change', { bubbles: true })); return s.value; })()"
        )
        await at_mock("_group", {"dropped": ["WP-3"]})
        await goto("/work")
        still = ["WP-1", "WP-2", "WP-4", "WP-5", "WP-7"]
        check("what's done or dropped waits until asked for", await until(listed, still) == still, str(await listed()))
        check("done is picked", await show("done") == "false")
        check("then it shows, and dropped still doesn't", await until(listed, sorted([*still, "WP-6"])) == sorted([*still, "WP-6"]), str(await listed()))
        check("dropped is picked too", await show("dropped") == "false")
        every = [f"WP-{n}" for n in range(1, 8)]
        check("then all show", await until(listed, every) == every, str(await listed()))
        check("one project is picked", await pick("P-1") == "P-1")
        check("and only its packages show", await until(listed, every[:3]) == every[:3], str(await listed()))
        check("a state is left out", await show("proposal") == "true")
        check("and its packages with it", await until(listed, ["WP-2", "WP-3"]) == ["WP-2", "WP-3"], str(await listed()))
        kept = "/work?show=backlog,in_progress,parked,review,done,dropped&project=P-1"
        check("the address has what's picked", await where() == kept, await where())
        await goto(kept)
        check("so a reload keeps it", await until(listed, ["WP-2", "WP-3"]) == ["WP-2", "WP-3"], str(await listed()))
        await cdp.js("document.querySelector('[data-package=WP-2] a').click()")
        await until(exists("article[data-package=WP-2]"), True)
        await cdp.js("[...document.querySelectorAll('a')].find(a => a.innerText.trim() === 'The board').click()")
        check("and so does coming back from a package", await until(where, kept) == kept, await where())
        # The address is there before the board, and its picker with it.
        await until(listed, ["WP-2", "WP-3"])
        check("no project is picked", await pick("none") == "none")
        check("those in no project can be picked", await until(listed, every[3:]) == every[3:], str(await listed()))
        await goto("/work")
        await until(listed, still)
        check("a package moves from here too", await exists("[data-package=WP-1] [data-move-to]")())

        # A blocked package's page starts with its blockers, and a blocker is
        # approved right there.
        await goto("/work?wp=WP-2")
        first = lambda: cdp.js("document.querySelector('article')?.firstElementChild?.getAttribute('aria-label')")
        check("a blocked package's page starts with its blockers", await until(first, "Waits for") == "Waits for")
        blocker = "document.querySelector('[data-blocker=WP-1]')"
        check("with what the blocker asks", await until(said("[data-blocker=WP-1] [data-testid=body]"), BODY) == BODY)
        check("the blocker has its button there", await until(lambda: button("Approve…", blocker), True))
        dialog = "(document.querySelector('dialog[open][data-move=approve]') ?? document.createElement('p'))"
        ready = f"[...{dialog}.querySelectorAll('button')].some(b => b.innerText.startsWith('Approve WP-') && !b.disabled)"
        await until(lambda: cdp.js(ready), True)
        check("which asks, then approves it", await button("Approve WP-1 as it reads", dialog))
        check("the blocker, by the body shown", await logged(http, f"approve WP-1 {sha}"), str(await log(http)))
        check("without leaving the page", await until(exists("article[data-package=WP-2] [data-blocker=WP-1][data-state=backlog]"), True))
        check("an approved one says drive takes it", await until(has("It's approved: drive takes it when it's its turn."), True))

        # Approving a package approves its parts, each as it reads.
        await at_mock("_board")
        await at_mock("_group", {"part_of": {"WP-1": "WP-8"}})
        async with http.post(f"{API}/work", json={"title": "The whole", "body": "All of it.", "repo": None}):
            pass
        await goto("/work?wp=WP-8")
        approval = "document.querySelector('article > section[aria-label=Body]')"
        check("the part is there to read before approving", await until(lambda: cdp.js(f"{approval}?.innerText.includes('Line two, with ünïcode.')"), True))
        await button("Approve…", approval)
        await until(lambda: cdp.js(ready), True)
        shown = await cdp.js(f"{dialog}.innerText")
        check("the dialog has both in full, each with its sha256",
              all(s in shown for s in ("All of it.", BODY, sha, hashlib.sha256(b"All of it.").hexdigest())), shown)
        check("one yes is for both", await button("Approve WP-8 and its part as they read", dialog))
        check("the part's sha256 goes along", await logged(http, f"with WP-1 {sha}"), str(await log(http)))
        check("both are approved", await until(exists("[data-package=WP-8][data-state=backlog] [data-blocker=WP-1][data-state=backlog]"), True))

        # A part with no text holds the whole back, and the page says which.
        await at_mock("_board")
        await at_mock("_group", {"part_of": {"WP-1": "WP-8"}})
        await at_mock("_fields", {"WP-1": {"body": ""}})
        async with http.post(f"{API}/work", json={"title": "The whole", "body": "All of it.", "repo": None}):
            pass
        await goto("/work?wp=WP-8")
        why = "WP-1, a part of it, has no text, so it can't be approved"
        check("a part with no text can't be approved with its whole", await until(lambda: cdp.js(f"{approval}?.innerText.includes({json.dumps(why)})"), True))
        check("so there's no button", not await button("Approve…", approval))

        # A proposal is 120 words at most.
        await goto("/work")
        await until(lambda: button("Propose a package"), True)
        await until(exists(form), True)
        await fill(f"{form} textarea", "word " * 121)
        check("the words are counted", await until(said(f"{form} [data-testid=words]"), "121 of 120 words") == "121 of 120 words")
        await button("Propose it", f"document.querySelector({json.dumps(form)})")
        check("too many aren't proposed", await until(has("Say it in 120 words"), True))
        await at_mock("_board")
    sys.exit(1 if failures else 0)


asyncio.run(main())
