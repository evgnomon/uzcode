// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Just enough Markdown for the pages written as Markdown (the privacy
// notice): headings, paragraphs, "- " lists, **bold**, `code` and bare
// https:// links. HTML comments are notes for whoever edits the file and are
// left out. Anything else reads as plain text.

export type Span = { kind: "text" | "bold" | "code" | "link"; text: string };

export type Block =
  | { kind: "heading"; level: number; spans: Span[] }
  | { kind: "paragraph"; spans: Span[] }
  | { kind: "list"; items: Span[][] };

const INLINE = /\*\*(.+?)\*\*|`([^`]+)`|(https:\/\/[^\s)]+[^\s).,;:])/g;

/** A line's text, cut into plain, bold, code and link spans. */
export function spans(text: string): Span[] {
  const out: Span[] = [];
  let at = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > at) out.push({ kind: "text", text: text.slice(at, m.index) });
    if (m[1] !== undefined) out.push({ kind: "bold", text: m[1] });
    else if (m[2] !== undefined) out.push({ kind: "code", text: m[2] });
    else out.push({ kind: "link", text: m[3] ?? "" });
    at = m.index + m[0].length;
  }
  if (at < text.length) out.push({ kind: "text", text: text.slice(at) });
  return out;
}

/** The blocks of a Markdown text, in order. */
export function blocks(md: string): Block[] {
  const out: Block[] = [];
  // A paragraph or list item goes on over the lines after it until a blank line.
  let lines: string[] = [];
  let items: string[][] = [];
  const flush = () => {
    if (lines.length) out.push({ kind: "paragraph", spans: spans(lines.join(" ")) });
    if (items.length) out.push({ kind: "list", items: items.map((i) => spans(i.join(" "))) });
    lines = [];
    items = [];
  };
  for (const raw of md.replace(/<!--[\s\S]*?-->/g, "").split("\n")) {
    const line = raw.trim();
    const heading = /^(#{1,6})\s+(.*)$/.exec(line);
    if (!line) flush();
    else if (heading) {
      flush();
      out.push({ kind: "heading", level: heading[1]!.length, spans: spans(heading[2]!) });
    } else if (line.startsWith("- ")) {
      if (lines.length) flush();
      items.push([line.slice(2)]);
    } else if (items.length) items[items.length - 1]!.push(line);
    else lines.push(line);
  }
  flush();
  return out;
}
