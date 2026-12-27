// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Passkeys for your clusters' admin tokens (#152): made here, on the
// console's own site, and asked for here when an admin shell opens. The
// cluster's controllers sign kubectl's token only for an assertion from
// one of them, on a challenge they issued; the API just carries it.

/** What the cluster's token signer asks a passkey to sign. */
export interface PasskeyChallenge {
  challenge: string;
  rp_id: string;
  /** The passkeys that may sign it, by credential id. */
  allow: string[];
}

export interface AdminPasskey {
  id: string;
  name: string;
  created_at: number;
}

export const fromB64 = (s: string): Uint8Array<ArrayBuffer> => {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};

export const toB64 = (buf: ArrayBuffer | Uint8Array): string => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

/** Whether this browser does passkeys at all. */
export const passkeysHere = () => typeof window !== "undefined" && !!window.PublicKeyCredential;

/**
 * Have one of the admins' passkeys sign `c`: the assertion, its parts in
 * base64url, as JSON in base64url, for the shell's socket (`&assertion=`).
 */
export async function touch(c: PasskeyChallenge): Promise<string> {
  if (!passkeysHere()) throw new Error("This browser can't use passkeys, so the admin shell's kubectl has no token.");
  const got = (await navigator.credentials.get({
    publicKey: {
      challenge: fromB64(c.challenge),
      rpId: c.rp_id,
      allowCredentials: c.allow.map((id) => ({ type: "public-key" as const, id: fromB64(id) })),
      userVerification: "required",
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!got) throw new Error("No passkey signed.");
  const r = got.response as AuthenticatorAssertionResponse;
  const assertion = {
    id: got.id,
    clientDataJSON: toB64(r.clientDataJSON),
    authenticatorData: toB64(r.authenticatorData),
    signature: toB64(r.signature),
  };
  return toB64(new TextEncoder().encode(JSON.stringify(assertion)));
}

/**
 * Make a passkey for your clusters, for the account `admin` (its id) on
 * the site `rpId`: what the API keeps of it.
 */
export async function makePasskey(rpId: string, admin: string, label: string, name: string, have: string[]) {
  if (!passkeysHere()) throw new Error("This browser can't make passkeys.");
  const made = (await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: "uzcode.ai clusters" },
      user: { id: new TextEncoder().encode(admin), name: label, displayName: `${label} (cluster admin)` },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      // ES256 only: what the controllers check.
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none",
      excludeCredentials: have.map((id) => ({ type: "public-key" as const, id: fromB64(id) })),
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!made) throw new Error("No passkey was made.");
  const r = made.response as AuthenticatorAttestationResponse;
  const key = r.getPublicKey?.();
  if (!key || r.getPublicKeyAlgorithm?.() !== -7)
    throw new Error("That passkey isn't an ES256 one, which the clusters check; try another.");
  return { id: made.id, public_key: toB64(key), name, client_data_json: toB64(r.clientDataJSON) };
}
