// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

import type { ReactNode } from "react";
import { FillLayout, Layout } from "@/components/layout";
import { useLocation, useTitle } from "@/lib/router";
import { Access } from "@/pages/access";
import { Account } from "@/pages/account";
import { Docs } from "@/pages/docs";
import { Groups } from "@/pages/groups";
import { Home } from "@/pages/home";
import { Hosts } from "@/pages/hosts";
import { GoLogIn } from "@/pages/login";
import { NotFound } from "@/pages/not-found";
import { Pricing } from "@/pages/pricing";
import { Privacy } from "@/pages/privacy";
import { Why } from "@/pages/why";
import { Work } from "@/pages/work";
import { Workspaces } from "@/pages/workspaces";

export interface Page {
  title: string;
  render: () => ReactNode;
  /** Built into HTML ahead of time (src/prerender.tsx), so it reads without JavaScript. */
  prerender?: boolean;
  /**
   * Fills the window and brings its own top bar, without the footer and the
   * shortcut keys, which would take the letters typed into a terminal.
   */
  fill?: boolean;
}

// Keep in step with PAGES in server/app.ts.
export const PAGES: Record<string, Page> = {
  "/": { title: "Ship real products from a prompt · uzcode.ai", render: () => <Home />, prerender: true },
  "/pricing": { title: "Pricing · uzcode.ai", render: () => <Pricing />, prerender: true },
  "/why": { title: "Use Code and/or Make AGI. · uzcode.ai", render: () => <Why />, prerender: true },
  "/docs": { title: "Under the hood · uzcode.ai", render: () => <Docs />, prerender: true },
  "/privacy": { title: "Privacy · uzcode.ai", render: () => <Privacy />, prerender: true },
  // IAM's: off to its pages (src/pages/login.tsx), and back.
  "/login": { title: "Log in · uzcode.ai", render: () => <GoLogIn key="login" /> },
  "/signup": { title: "Sign up · uzcode.ai", render: () => <GoLogIn key="signup" signup /> },
  "/forgot": { title: "Forgot your password · uzcode.ai", render: () => <GoLogIn key="forgot" /> },
  "/account": { title: "Your account · uzcode.ai", render: () => <Account /> },
  "/hosts": { title: "Your hosts · uzcode.ai", render: () => <Hosts /> },
  "/groups": { title: "Your node groups · uzcode.ai", render: () => <Groups /> },
  "/workspaces": { title: "Your workspaces · uzcode.ai", render: () => <Workspaces />, fill: true },
  "/work": { title: "Work packages · uzcode.ai", render: () => <Work /> },
  "/access": { title: "You need access · uzcode.ai", render: () => <Access /> },
};

export const NOT_FOUND: Page = { title: "Not found · uzcode.ai", render: () => <NotFound />, prerender: true };

export function App() {
  const { path } = useLocation();
  const page = PAGES[path] ?? NOT_FOUND;
  useTitle(page.title);
  return page.fill ? <FillLayout>{page.render()}</FillLayout> : <Layout>{page.render()}</Layout>;
}
