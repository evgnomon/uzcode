// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// /why: "Use Code and/or Make AGI.": HGL/z, why AGI, who may own it, and the
// principles. The landing page links here from its footer.

import { CodeXml } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Section } from "@/components/layout";
import { AGI } from "@/content";
import { links } from "@/lib/links";

/** Now, next, who owns it, and the principles. */
function WhyAgi() {
  const column = (c: { heading: string; points: string[] }) => (
    <div>
      <h3 className="mb-3 font-mono text-xs tracking-wide text-muted-foreground uppercase">{c.heading}</h3>
      <ul className="space-y-3">
        {c.points.map((p) => (
          <li key={p} className="border-l-2 pl-3 text-sm text-muted-foreground">
            {p}
          </li>
        ))}
      </ul>
    </div>
  );
  return (
    <Section className="border-t">
      <div className="wrap">
        <p className="mb-2 text-sm font-medium text-primary-text">{AGI.kicker}</p>
        <h2 className="mb-8 max-w-[28ch] text-[clamp(22px,3.4vw,28px)] leading-[1.2] tracking-[-0.02em]">{AGI.title}</h2>
        <div className="mb-10 grid gap-8 md:grid-cols-2">
          {column(AGI.now)}
          {column(AGI.next)}
        </div>
        <blockquote className="mb-10 border border-primary-text bg-primary/5 px-5 py-4">
          <p className="mb-2 text-[clamp(17px,2.4vw,20px)] leading-snug font-semibold">{AGI.owner}</p>
          <p className="max-w-[70ch] text-sm text-muted-foreground">{AGI.ownerNote}</p>
        </blockquote>
        <h3 className="mb-6 text-base">{AGI.principlesTitle}</h3>
        <div className="mb-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {AGI.principles.map((p) => (
            <Card key={p.title} className="gap-2 py-5 shadow-none">
              <CardContent className="px-5">
                <span className="mb-3 inline-block border px-1.5 font-mono text-[11px] text-muted-foreground">{p.tag}</span>
                <h4 className="mb-2">{p.title}</h4>
                <p className="text-[13px] text-muted-foreground">{p.body}</p>
              </CardContent>
            </Card>
          ))}
        </div>
        <p className="mb-2 text-base font-semibold">{AGI.close}</p>
        <p className="text-sm text-muted-foreground">
          Read more:{" "}
          {AGI.reading.map((r, i) => (
            <span key={r.href}>
              {i > 0 && " · "}
              <a href={r.href} className="text-primary-text hover:underline">
                {r.title}
              </a>
            </span>
          ))}
        </p>
      </div>
    </Section>
  );
}

export function Why() {
  return (
    <>
      <section className="pt-14 pb-10 sm:pt-20 sm:pb-14">
        <div className="wrap max-w-[760px]">
          <h1 className="mb-8 text-[clamp(28px,5.5vw,44px)] leading-[1.15] font-semibold tracking-[-0.02em]">{AGI.tagline}</h1>
          <div className="mb-8 max-w-[60ch] space-y-3 text-base text-muted-foreground">
            {AGI.intro.map((line) => (
              <p key={line}>{line}</p>
            ))}
          </div>
          <a
            href={links().repo}
            className="mb-10 inline-flex items-center gap-2 border border-primary-text bg-primary/10 px-3 py-1.5 text-sm font-semibold text-primary-text transition-colors hover:bg-primary hover:text-primary-foreground"
          >
            <CodeXml className="size-4" strokeWidth={1.75} />
            {AGI.openSource}
          </a>
          <h2 className="mb-2 text-base">{AGI.meaning.q}</h2>
          <p className="max-w-[60ch] text-sm text-muted-foreground">{AGI.meaning.a}</p>
        </div>
      </section>
      <WhyAgi />
    </>
  );
}
