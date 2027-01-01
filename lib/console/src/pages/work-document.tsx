// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// A document a package handed in (/work?wp=WP-N&doc=2): a report or a plan,
// as a page to read, with its images and files and the deliveries before and
// after it. Its text is whatever a model wrote or found. It's Markdown made
// into React's own elements, never HTML: a tag or a comment in it shows as
// the text it is, so nothing in it runs and nothing is hidden. Its images
// come only from what was handed in with it; one from elsewhere is a link,
// so reading tells nobody. What may be read at all is the API's to say.

import { useEffect, useState, type ComponentProps, type ReactNode } from "react";
import { ArrowLeft, Download } from "lucide-react";
import Markdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { ErrorNote, Notice, problem } from "@/components/layout";
import { apiUrl, get } from "@/lib/api";
import { bytesText, documentHref, filePath, headingIds, targetOf, type WorkDocument } from "@/lib/document";
import { Link } from "@/lib/router";
import { cn } from "@/lib/utils";
import { workHref } from "@/lib/work";

const LINK = "text-primary-text underline decoration-dotted underline-offset-2 [overflow-wrap:anywhere] hover:decoration-solid";

const moment = (at: string) => new Date(at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** What the text's elements are made of: links and images go where targetOf says, or nowhere. */
function componentsFor(doc: WorkDocument): Components {
  const href = (url: string | undefined) => {
    const target = targetOf(url ?? "", doc);
    if (!target) return null;
    if ("place" in target) return `#${target.place}`;
    return "file" in target ? apiUrl() + filePath(doc, target.file.name) : target.outside;
  };
  const anchor = (to: string | null, children: ReactNode, rest: ComponentProps<"a"> = {}) =>
    to === null ? (
      <span title="This link leads nowhere">{children}</span>
    ) : (
      <a {...rest} href={to} className={LINK} {...(to.startsWith("#") ? {} : { target: "_blank", rel: "noopener noreferrer" })}>
        {children}
      </a>
    );
  return {
    a: ({ node: _, href: url, children, id, title }) => anchor(href(url), children, { id, title }),
    img: ({ node: _, src, alt, title }) => {
      const url = typeof src === "string" ? src : "";
      const target = targetOf(url, doc);
      if (target && "file" in target && target.file.media_type.startsWith("image/"))
        return <img src={href(url)!} alt={alt ?? ""} title={title} loading="lazy" />;
      return anchor(href(url), alt || url);
    },
    table: ({ node: _, ...props }) => (
      <div className="overflow-x-auto">
        <table {...props} />
      </div>
    ),
  };
}

function View({ doc }: { doc: WorkDocument }) {
  useEffect(() => {
    const was = document.title;
    document.title = `${doc.title} · ${doc.key} · uzcode.ai`;
    return () => void (document.title = was);
  }, [doc]);
  const latest = doc.versions.at(-1)?.version ?? doc.version;
  return (
    <>
      <header className="mb-6 text-xs text-muted-foreground">
        <p data-testid="delivery">
          <span className="font-mono">{doc.key}</span> · document {doc.version} of {latest} · handed in {moment(doc.created_at)}
          {doc.worker ? (
            <>
              {" by "}
              <span className="font-mono">{doc.worker}</span>
            </>
          ) : null}
        </p>
        {doc.versions.length > 1 ? (
          <nav aria-label="Deliveries" className="mt-2 flex flex-wrap gap-x-3 gap-y-1">
            {doc.versions.map((v) => (
              <Link
                key={v.version}
                href={documentHref(doc.key, v.version)}
                aria-current={v.version === doc.version ? "page" : undefined}
                title={`${v.title}, ${moment(v.created_at)}`}
                className={cn("font-mono hover:underline", v.version === doc.version ? "text-foreground" : "text-primary-text")}
              >
                {v.version}
              </Link>
            ))}
          </nav>
        ) : null}
      </header>
      {doc.version < latest ? (
        <Notice>
          This is how it was handed in then.{" "}
          <Link href={documentHref(doc.key, latest)} className={LINK}>
            Document {latest} is the latest.
          </Link>
        </Notice>
      ) : null}
      <article aria-label={doc.title} data-document={`${doc.key}/${doc.version}`} className="document">
        <Markdown remarkPlugins={[remarkGfm]} rehypePlugins={[headingIds]} urlTransform={(url) => url} components={componentsFor(doc)}>
          {doc.body}
        </Markdown>
      </article>
      {doc.files.length > 0 ? (
        <section aria-label="Files" className="mt-10 border-t pt-4">
          <h2 className="mb-2 text-sm">Files</h2>
          <ul className="space-y-1 text-xs">
            {doc.files.map((f) => (
              <li key={f.name} data-file={f.name} className="flex items-baseline gap-2">
                <a href={apiUrl() + filePath(doc, f.name)} className="inline-flex items-center gap-1 font-mono text-primary-text [overflow-wrap:anywhere] hover:underline">
                  <Download className="size-3 shrink-0" />
                  {f.name}
                </a>
                <span className="text-muted-foreground">{bytesText(f.size)}</span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  );
}

export default function DocumentPage({ pkey, version }: { pkey: string; version: number }) {
  const [doc, setDoc] = useState<WorkDocument | null>(null);
  const [error, setError] = useState<ReactNode>("");
  // A delivery stays as it was, so it's read once.
  useEffect(() => {
    const asked = new AbortController();
    get<WorkDocument>(`/work/${encodeURIComponent(pkey)}/documents/${version}`, asked.signal)
      .then(setDoc)
      .catch((err: Error) => asked.signal.aborted || setError(problem(err)));
    return () => asked.abort();
  }, [pkey, version]);
  return (
    <div className="max-w-[800px]">
      <Link href={workHref(pkey)} className="mb-4 inline-flex items-center gap-1 text-xs text-muted-foreground hover:underline">
        <ArrowLeft className="size-3" /> {pkey}
      </Link>
      {error ? <ErrorNote>{error}</ErrorNote> : null}
      {doc === null && !error ? <p className="text-muted-foreground">Loading the document…</p> : null}
      {doc ? <View doc={doc} /> : null}
    </div>
  );
}
