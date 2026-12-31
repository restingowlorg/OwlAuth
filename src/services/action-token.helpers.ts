/**
 * Pieces shared by the flows that issue action tokens (password recovery, email
 * verification). Each flow keeps its own purpose, messages and audit events.
 */

/** Bytes of randomness in each half of a token. 16 identifies, 32 authenticates. */
export const SELECTOR_BYTES = 16;
export const VERIFIER_BYTES = 32;

/**
 * A token is `selector.verifier`. Splitting on the first separator only means a verifier
 * that somehow contains one cannot change which row is looked up.
 */
export function parseActionToken(token: string): { selector: string; verifier: string } | null {
  if (!token) return null;

  const separator = token.indexOf(".");
  if (separator <= 0 || separator === token.length - 1) return null;

  return {
    selector: token.slice(0, separator),
    verifier: token.slice(separator + 1)
  };
}

/**
 * Set search parameters on `baseUrl` through the URL API, so existing query parameters and
 * any fragment survive, and a parameter already present is replaced rather than duplicated.
 */
export function buildTokenUrl(baseUrl: string, params: Record<string, string>): string {
  const url = new URL(baseUrl);
  for (const [name, value] of Object.entries(params)) {
    url.searchParams.set(name, value);
  }
  return url.toString();
}

/** Wait until at least `minimumMs` has passed since `startedAt`. */
export async function enforceMinimumDuration(startedAt: number, minimumMs: number): Promise<void> {
  const remaining = minimumMs - (Date.now() - startedAt);

  if (remaining > 0) {
    await new Promise((resolve) => setTimeout(resolve, remaining));
  }
}

/**
 * Run `work` on a later turn of the event loop. `setImmediate` waits until the caller's code
 * after `await request()` has run, however many async layers sit between, so even a
 * synchronous audit sink or delivery callback cannot hold up the result. Errors are dropped
 * here; every piece of work passed in reports its own failures.
 */
export function runAfterResponse(work: () => void | Promise<void>): void {
  setImmediate(() => {
    void Promise.resolve()
      .then(work)
      .catch(() => {});
  });
}
