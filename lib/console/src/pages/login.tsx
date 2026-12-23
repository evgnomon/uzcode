// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Logging in, signing up and a forgotten password are IAM's: the
// company's own, wherever the API's IAM_URL says (#205). These pages send the browser to the API's login,
// which goes on to IAM and comes back here with a session. The console's
// server sends it on before the page loads; this is for the pages reached
// from inside the app.

import { useEffect } from "react";
import { Section } from "@/components/layout";
import { apiUrl } from "@/lib/api";
import { loginUrl } from "@/lib/login";
import { useLocation } from "@/lib/router";

export function GoLogIn({ signup = false }: { signup?: boolean }) {
  const { query } = useLocation();
  const next = query.get("next");
  useEffect(() => window.location.replace(loginUrl(apiUrl(), next, signup)), [next, signup]);
  return (
    <Section>
      <div className="wrap max-w-[380px]">
        <p className="text-muted-foreground">Taking you to {signup ? "sign up" : "log in"}…</p>
      </div>
    </Section>
  );
}
