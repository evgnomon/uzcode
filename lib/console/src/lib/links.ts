// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Where the pages' links out of the console go: uzcode's own places, or those
// of whoever runs this console (server/config.ts's FORGE_URL, REPO_URL and
// PRIVACY_URL). The server writes them into each page, as <meta>s for the
// scripts and over ours in the HTML rendered ahead of time, so a page reads
// the same before and after its scripts run.

export interface Links {
  /** The forge work packages' repositories, issues and commits are on. */
  forge: string;
  /** The repository this uzcode is made from: "Source on ...". */
  repo: string;
  /** What's kept about people: our notice, on /privacy here, or the owner's own. */
  privacy: string;
}

export const OURS: Readonly<Links> = {
  forge: "https://git.clusterlean.com",
  repo: "https://git.clusterlean.com/uzcode/uzcode",
  privacy: "/privacy",
};

/** The <meta> each is in. */
export const LINK_METAS: Readonly<Links> = { forge: "uz-forge", repo: "uz-repo", privacy: "uz-privacy" };

/** This page's links: what it says, else ours. */
export function links(): Links {
  if (typeof document === "undefined") return OURS;
  const at = (name: keyof Links) => document.querySelector<HTMLMetaElement>(`meta[name="${LINK_METAS[name]}"]`)?.content || OURS[name];
  return { forge: at("forge"), repo: at("repo"), privacy: at("privacy") };
}

/** The name a link's label gives its place: `git.clusterlean.com`. */
export const hostOf = (url: string) => new URL(url).host;
