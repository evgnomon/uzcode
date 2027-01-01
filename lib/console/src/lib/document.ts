// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// The documents packages hand in (ADR-0005): where the links and images in
// one lead. Its text is whatever a model wrote or found, so a target is only
// followed when it's one of the document's own files, a place in it, or a
// plain web or mail address. No React here, so the tests can read it too.

/** One delivery, as a package lists its own. */
export type Delivery = {
  version: number;
  /** The text's first line that says something. */
  title: string;
  /** Which uz handed it in, when it said so. */
  worker?: string | null;
  created_at: string;
};

export type DocumentFile = { name: string; media_type: string; size: number };

/** GET /work/{key}/documents/{version}. */
export type WorkDocument = Delivery & {
  /** The package's. */
  key: string;
  /** Markdown. */
  body: string;
  files: DocumentFile[];
  /** Every delivery of the package, the first one first. */
  versions: Delivery[];
};

/** The page of a package's delivery. */
export const documentHref = (key: string, version: number) => `/work?wp=${encodeURIComponent(key)}&doc=${version}`;

/** The delivery the board's query names, checked, else null. */
export function documentVersion(query: URLSearchParams): number | null {
  const doc = query.get("doc") ?? "";
  return /^[1-9][0-9]{0,8}$/.test(doc) ? Number(doc) : null;
}

/** Where the API has a file of it. */
export const filePath = (doc: Pick<WorkDocument, "key" | "version">, name: string) =>
  `/work/${encodeURIComponent(doc.key)}/documents/${doc.version}/files/${name.split("/").map(encodeURIComponent).join("/")}`;

/** What a target in the text is: a file handed in with it, a place in it, or an address outside. */
export type Target = { file: DocumentFile } | { place: string } | { outside: string };

/** What's before the headings' ids, so that none is an id the page has. */
export const PLACE = "doc-";

/** What `url` in `doc` leads to; null for what isn't followed (`javascript:`, a file that isn't there). */
export function targetOf(url: string, doc: Pick<WorkDocument, "files">): Target | null {
  if (url.startsWith("#")) {
    // The footnotes' own are as remark-gfm made them.
    const id = url.slice(1);
    return id ? { place: id.startsWith("user-content-") ? id : PLACE + id } : null;
  }
  if (/^(https?|mailto):/i.test(url)) return URL.canParse(url) ? { outside: url } : null;
  let name = url.replace(/[?#].*$/, "").replace(/^(\.\/)+/, "");
  try {
    name = decodeURIComponent(name);
  } catch {
    // A "%" that is only that.
  }
  const file = doc.files.find((f) => f.name === name);
  return file ? { file } : null;
}

/** A file's size, as people read it. */
export function bytesText(bytes: number): string {
  if (bytes < 1000) return `${bytes} B`;
  return bytes < 999_500 ? `${Math.round(bytes / 1000)} kB` : `${(bytes / 1_000_000).toFixed(1)} MB`;
}

/** The parts of the tree react-markdown renders that the headings' ids take. */
type Node = { type: string; tagName?: string; value?: string; properties?: Record<string, unknown>; children?: Node[] };

const said = (node: Node): string => node.value ?? (node.children ?? []).map(said).join("");

/** Gives each heading the id a link to it has on a forge ("What we found" is #what-we-found), behind PLACE. */
export function headingIds() {
  return (tree: Node) => {
    const taken = new Map<string, number>();
    const walk = (node: Node) => {
      if (/^h[1-6]$/.test(node.tagName ?? "") && !node.properties?.id) {
        const slug = said(node)
          .trim()
          .toLowerCase()
          .replace(/[^\p{L}\p{N}\s_-]/gu, "")
          .replace(/\s/g, "-");
        const before = taken.get(slug) ?? 0;
        taken.set(slug, before + 1);
        node.properties = { ...node.properties, id: PLACE + slug + (before ? `-${before}` : "") };
      }
      node.children?.forEach(walk);
    };
    walk(tree);
  };
}
