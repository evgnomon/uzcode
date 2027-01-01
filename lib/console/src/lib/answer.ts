// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

// Reading what the API answers. No React here, so the tests can read it too.

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    /** For a 403, the permission the account hasn't got (e.g. `hosts.enroll`). */
    readonly missing?: string,
    /** For a 403 for a staff permission the account holds: a passkey touch at IAM opens it. */
    readonly passkey = false,
  ) {
    super(message);
  }
}

const ON_OUR_SIDE = "Something went wrong on our side. Please try again in a moment.";

/** The JSON in an answer, `{}` for an empty one; undefined when it's something else. */
function parsed(text: string) {
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * The JSON `ask` is answered with; anything but a whole, good answer is an
 * error. One that `signal` cancelled is thrown as it is, also when it was
 * halfway here: taken for an empty one, it had the page look for a list
 * that wasn't in it.
 */
export async function answered<T>(ask: () => Promise<Response>, signal?: AbortSignal): Promise<T> {
  let res: Response;
  let text: string;
  try {
    res = await ask();
    text = await res.text();
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new ApiError("We can't reach uzcode.ai just now. Check your connection and try again.", 0);
  }
  const json = parsed(text);
  if (!res.ok)
    throw new ApiError(
      typeof json?.detail === "string" ? json.detail : ON_OUR_SIDE,
      res.status,
      typeof json?.missing === "string" ? json.missing : undefined,
      json?.passkey === true,
    );
  if (json === undefined) throw new ApiError(ON_OUR_SIDE, res.status);
  return json as T;
}
