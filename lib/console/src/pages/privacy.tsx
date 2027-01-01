// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// /privacy: what uzcode.ai keeps about you, why and for how long. The notice
// itself is src/privacy-notice.md, built into the bundle; IAM's sign-up page
// and the footer link here. It is ours: a console whose owner has a notice of
// their own (PRIVACY_URL, lib/links.ts) sends /privacy there instead.

import { Section } from "@/components/layout";
import { blocks, type Block, type Span } from "@/lib/markdown";
import notice from "@/privacy-notice.md?raw";

const BLOCKS = blocks(notice);

function Spans({ spans }: { spans: Span[] }) {
  return spans.map((s, i) =>
    s.kind === "bold" ? (
      <strong key={i} className="font-semibold text-foreground">
        {s.text}
      </strong>
    ) : s.kind === "code" ? (
      <code key={i} className="font-mono text-[0.9em] text-foreground">
        {s.text}
      </code>
    ) : s.kind === "link" ? (
      <a key={i} href={s.text} className="text-primary-text hover:underline">
        {s.text}
      </a>
    ) : (
      <span key={i}>{s.text}</span>
    ),
  );
}

function Piece({ block }: { block: Block }) {
  switch (block.kind) {
    case "heading":
      return block.level === 1 ? (
        <h1 className="mb-6 text-xl">
          <Spans spans={block.spans} />
        </h1>
      ) : (
        <h2 className="mt-10 mb-3 text-base font-semibold">
          <Spans spans={block.spans} />
        </h2>
      );
    case "paragraph":
      return (
        <p className="mb-4 text-base text-muted-foreground">
          <Spans spans={block.spans} />
        </p>
      );
    case "list":
      return (
        <ul className="mb-4 space-y-2">
          {block.items.map((item, i) => (
            <li key={i} className="border-l-2 pl-3 text-base text-muted-foreground">
              <Spans spans={item} />
            </li>
          ))}
        </ul>
      );
  }
}

export function Privacy() {
  return (
    <Section className="pt-12">
      <div className="wrap">
        <article className="max-w-[70ch]">
          {BLOCKS.map((b, i) => (
            <Piece key={i} block={b} />
          ))}
        </article>
      </div>
    </Section>
  );
}
