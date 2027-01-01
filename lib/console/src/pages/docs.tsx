// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// /docs: what's under the hood, for whoever wants to know how it works: the
// uz commands the agent runs, and uzcoded on every node.

import { Card, CardContent } from "@/components/ui/card";
import { PageHead, Section } from "@/components/layout";
import { FEATURES, INSIDE, TOOLS } from "@/content";
import { hostOf, links } from "@/lib/links";

/** The uz commands the agent reaches for, in a terminal frame. */
function Toolbox() {
  return (
    <div className="border bg-background font-mono text-xs leading-normal">
      <div className="flex items-center justify-between border-b px-4 py-2 text-muted-foreground">
        <span>$ uz help</span>
        <span>one tool, the whole team</span>
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 px-4 py-3">
        {TOOLS.map((t) => (
          <div key={t.cmd} className="contents">
            <dt className="text-primary-text">{t.cmd}</dt>
            <dd className="text-muted-foreground">{t.does}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function Docs() {
  const { repo } = links();
  return (
    <>
      <PageHead title="Under the hood.">
        Here's how uzcode does it, if you'd like to know: the uz commands your agent runs, and the small daemon on
        every node that keeps it all set up.
      </PageHead>
      <Section className="border-b bg-card">
        <div className="wrap grid items-center gap-10 md:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
          <div>
            <p className="mb-2 text-sm font-medium text-primary-text">{INSIDE.kicker}</p>
            <h2 className="mb-4 text-[clamp(22px,3.4vw,28px)] leading-[1.2] tracking-[-0.02em]">{INSIDE.close}</h2>
            <p className="mb-4 max-w-[60ch] text-base text-muted-foreground">{INSIDE.body}</p>
            <p className="mb-4 max-w-[60ch] text-base">{INSIDE.team}</p>
            <p className="text-base font-semibold">{INSIDE.ship}</p>
          </div>
          <Toolbox />
        </div>
      </Section>
      <Section>
        <div className="wrap">
          <h2 className="mb-6 text-base">What you get.</h2>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <Card key={f.title} className="gap-2 py-5 shadow-none">
                <CardContent className="px-5">
                  <span className="mb-3 inline-block border px-1.5 font-mono text-[11px] text-muted-foreground">{f.tag}</span>
                  <h3 className="mb-2">{f.title}</h3>
                  <p className="text-[13px] text-muted-foreground">{f.body}</p>
                </CardContent>
              </Card>
            ))}
          </div>
          <p className="mt-8 max-w-[60ch] text-base text-muted-foreground">
            uzcode is freely distributed. The full docs are with the code,{" "}
            <a href={`${repo}/src/branch/master/docs`} className="text-primary-text hover:underline">
              {`on ${hostOf(repo)}`}
            </a>
            .
          </p>
        </div>
      </Section>
    </>
  );
}
