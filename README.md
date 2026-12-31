# owlauth

<p align="center">
  <img src="https://raw.githubusercontent.com/restingowlorg/OwlAuth/main/docs/assets/restingowl-logo.png" alt="owlauth logo" width="320" />
</p>

---

[![npm package](https://img.shields.io/badge/npm-%40restingowlorg%2Fowlauth-CB3837?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@restingowlorg/owlauth) [![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933?style=flat-square&logo=node.js&logoColor=white)](https://www.npmjs.com/package/@restingowlorg/owlauth) [![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Open-source OWASP-aligned authentication and account-security library for Node.js.

owlauth, published as `@restingowlorg/owlauth`, gives your Node.js app the core pieces of authentication: credentials login, magic links, password checks, and security-focused audit logging. It works with PostgreSQL and MongoDB and stays out of your framework.

- **Package:** `@restingowlorg/owlauth`
- **Latest stable tag:** `latest`
- **Prerelease tag:** `next`
- **Install:** `npm install @restingowlorg/owlauth`
- **Developer guide:** [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md)

## What You Get

- **Credentials authentication**: Sign up users, log them in, and rotate passwords through one library surface.
- **Passwordless magic links**: Request, verify, and consume single-use login tokens.
- **Password recovery**: A dedicated reset flow, separate from magic-link login, with enumeration-safe requests and atomic single-use tokens.
- **Email verification**: Prove a user controls their mailbox, and optionally require it before password login, magic links, or recovery.
- **PostgreSQL and MongoDB adapters**: Use the same auth API across two common persistence stacks.
- **Password hygiene controls**: Enforce minimum strength with `zxcvbn`, reject context-based weak passwords, and check candidate passwords against Have I Been Pwned using the k-anonymity API.
- **Typed audit events**: Every auth operation emits a versioned, redacted event to a per-manager audit sink you supply, or to the console by default. Passwords, tokens, cookies, and authorization data are never included. See [Audit Events](docs/AUDIT_EVENTS.md).
- **Request tracing support**: Pass a `correlationId` through auth operations to align library logs with your application logs.
- **Pluggable cryptography**: Swap the default crypto adapter if your stack requires a different hashing or token strategy.
- **Typed, predictable results**: Every auth method returns a consistent `AuthResult<T>` shape.

## Support Matrix

| Area          | Current Support                                                |
| ------------- | -------------------------------------------------------------- |
| Runtime       | Node.js 18+                                                    |
| Language      | TypeScript, JavaScript                                         |
| Module output | CommonJS                                                       |
| Databases     | PostgreSQL, MongoDB                                            |
| Auth flows    | Credentials, Magic Link, Password Recovery, Email Verification |

## Installation

```bash
npm install @restingowlorg/owlauth
```

## Quick Start

```ts
import { createAuthManager, PostgresAdapter } from "@restingowlorg/owlauth";

const auth = await createAuthManager({
  adapter: new PostgresAdapter({
    postgresUrl: process.env.POSTGRES_URL!,
    userTableName: "users",
    magicLinkTableName: "magic_links"
  }),
  authTypes: ["credentials", "magicLink"],
  blockedPasswords: ["company-name", "product-name"],
  pwnedPasswordFailClosed: true,
  customMaskingKeys: ["apiKey", "accessToken"]
});

const signup = await auth.credentials.signup(
  "user@example.com",
  "engineer01",
  "CorrectHorseBatteryStaple!2026",
  { correlationId: "req_123" }
);

if (signup.success) {
  console.log(signup.data.user.email);
}

await auth.disconnectDB();
```

## Database Adapters

### PostgreSQL

```ts
import { createAuthManager, PostgresAdapter } from "@restingowlorg/owlauth";

const auth = await createAuthManager({
  adapter: new PostgresAdapter({
    postgresUrl: process.env.POSTGRES_URL!,
    userTableName: "users",
    userSchema: "public",
    magicLinkTableName: "magic_links",
    magicLinkSchema: "public"
  }),
  authTypes: ["credentials", "magicLink"]
});
```

### MongoDB

```ts
import { createAuthManager, MongoAdapter } from "@restingowlorg/owlauth";

const auth = await createAuthManager({
  adapter: new MongoAdapter({
    mongoUri: process.env.MONGO_URI!,
    userCollectionName: "users",
    magicLinkCollectionName: "magic_links"
  }),
  authTypes: ["credentials", "magicLink"]
});
```

### Required User-Identity Constraints

The built-in adapters validate these requirements during initialization. Create the constraints before deploying a version that includes this validation. If the table or collection already contains duplicate values, resolve those duplicates before creating the unique index.

PostgreSQL requires `id`, `email`, `username`, `password`, and `updated_at` columns. `email` and `username` must be `NOT NULL` and each must have their own non-partial, single-column unique constraint or index:

```sql
ALTER TABLE public.users
  ALTER COLUMN email SET NOT NULL,
  ALTER COLUMN username SET NOT NULL;

CREATE UNIQUE INDEX users_email_unique_idx ON public.users (email);
CREATE UNIQUE INDEX users_username_unique_idx ON public.users (username);
```

MongoDB requires non-partial, non-sparse, unique single-field indexes on both fields. The application must ensure every user document has both fields:

```js
db.users.createIndex({ email: 1 }, { unique: true, name: "users_email_unique_idx" });
db.users.createIndex({ username: 1 }, { unique: true, name: "users_username_unique_idx" });
```

These constraints are the final protection against concurrent signup requests. OwlAuth still performs pre-checks to return a useful response, but it also converts a datastore duplicate-key race into the same safe `409 Unable to create account.` response.

### Account Identity State

Optional, and off by default. When enabled, OwlAuth tracks whether an account is `active`, `pending_email_verification`, or `disabled`, and authenticates only the statuses that permit it — a `disabled` account, an unrecognised status, and an account with no record at all are all refused.

```ts
const auth = await createAuthManager({
  adapter: new PostgresAdapter({
    postgresUrl: process.env.POSTGRES_URL!,
    userTableName: "users",
    accountSecurityTableName: "account_security" // Mongo: accountSecurityCollectionName
  }),
  authTypes: ["credentials"],
  accountSecurity: true
});
```

| Status                       | Effect on authentication                                                                                                        |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `active`                     | Authenticates normally.                                                                                                         |
| `pending_email_verification` | Authenticates normally, unless [email verification](#email-verification-flow) requires a verified address for that flow.        |
| `disabled`                   | Denied. Login returns the same `401 Invalid credentials.` as a wrong password, and magic links are neither issued nor accepted. |
| anything else                | Denied. A status owlauth does not recognise — a typo or case mismatch — fails safe rather than permitting authentication.       |
| **no record**                | Denied. The account was never provisioned, so it cannot authenticate until a record exists.                                     |

`signup()` records a new account as `active` (or `pending_email_verification` with [`emailVerification.requireOnSignup`](#email-verification-flow)), and **returns a failure if it cannot**. The user row cannot be rolled back, so the guarantee is that an unprovisioned account is unreachable: no record means no authentication, on either path, including during the provisioning window. Retrying the signup finishes provisioning while still answering with the ordinary duplicate response, and leaves an account that already has a record untouched.

A status that does not permit authentication also refuses `changePassword()`, with the same response as a wrong current password.

Applications set `disabled` with their own database write. Apart from email verification, which moves `pending_email_verification` to `active`, OwlAuth exposes no status-management API. **Do not disable an account by deleting its record** — a deleted record is indistinguishable from an unfinished signup, so the next signup attempt for that address would recreate it as `active`. Set `status` to `disabled` instead.

> **⚠️ The migration backfill is mandatory.** Existing users have no record, and a missing record denies authentication. Run the [migration](docs/migrations/ROOS-34-account-identity-state.md) in full, including the backfill, before enabling the option — it includes a query to verify no user is left behind.

The status check runs **after** password verification and reuses the generic failure response, so the endpoint cannot be used to discover which accounts are disabled.

Enforcement follows the `accountSecurity` option, not the presence of a repository. A custom adapter that returns an account security repository while the option is disabled changes nothing. Conversely, enabling the option without a repository is a configuration error and fails at startup rather than silently enforcing nothing — so a custom adapter must return `accountSecurityRepo` from `connect()` when the option is enabled.

> **Note:** `disabled` is durable account policy, not brute-force lockout. OwlAuth stores no failed-attempt counters, source addresses, or lockout timers. Throttle your endpoints separately.

Enabling this requires the table or collection to exist first — OwlAuth validates its schema while connecting. PostgreSQL must carry a `CHECK` constraint restricting `status`; MongoDB must carry an equivalent `$jsonSchema` collection validator, since there are no columns to constrain. Both are rejected at startup if absent. See the [migration and rollback guide](docs/migrations/ROOS-34-account-identity-state.md).

## Cryptography

owlauth ships with a default `BcryptAdapter` (10 rounds). You can customize it or provide your own implementation of `ICryptoAdapter`.

### Customizing Default Crypto

```ts
import { createAuthManager, BcryptAdapter } from "@restingowlorg/owlauth";

const auth = await createAuthManager({
  // ... rest of config
  cryptoAdapter: new BcryptAdapter()
});
```

### Implementing Your Own

If you need Argon2, PBKDF2, or a custom token strategy, implement the `ICryptoAdapter` interface:

```ts
import { ICryptoAdapter } from "@restingowlorg/owlauth";

class MyCrypto implements ICryptoAdapter {
  async hashPassword(p: string) {
    /* ... */
  }
  async verifyPassword(p: string, h: string) {
    /* ... */
  }
  generateToken() {
    /* ... */
  }
  async hashToken(t: string) {
    /* ... */
  }
  async verifyToken(t: string, h: string) {
    /* ... */
  }
}

const auth = await createAuthManager({
  // ...
  cryptoAdapter: new MyCrypto()
});
```

## Core Usage

### Credentials Flow

```ts
import {
  AuthResult,
  SignupResult,
  LoginResult,
  ChangePasswordResult
} from "@restingowlorg/owlauth";

const signup: AuthResult<SignupResult> = await auth.credentials.signup(
  "user@example.com",
  "engineer01",
  "CorrectHorseBatteryStaple!2026"
);

const login: AuthResult<LoginResult> = await auth.credentials.login(
  "user@example.com",
  "CorrectHorseBatteryStaple!2026",
  {
    correlationId: "req_login_001"
  }
);

const passwordChange: AuthResult<ChangePasswordResult> = await auth.credentials.changePassword(
  "user_id123456",
  "current_strong_password",
  "new_strong_password_example",
  {
    correlationId: "req_password_001"
  }
);
```

### Magic Link Flow

```ts
import {
  AuthResult,
  RequestMagicLinkResult,
  VerifyMagicLinkResult,
  ConsumeMagicLinkResult
} from "@restingowlorg/owlauth";

const requested: AuthResult<RequestMagicLinkResult> = await auth.magicLink.request(
  "user@example.com",
  { correlationId: "req_magic_001" }
);

if (requested.success) {
  const token = requested.data;
  const verified: AuthResult<VerifyMagicLinkResult> = await auth.magicLink.verify(token);
  const consumed: AuthResult<ConsumeMagicLinkResult> = await auth.magicLink.consume(token);
}
```

`request()` returns a high-entropy raw token string. Pass this exact token to `verify()` and `consume()`; do not split, transform, or decode it. OwlAuth stores only a SHA-256 hash of the token. Internally, the first 16 characters are used as a database lookup key before the full token hash is verified.

> **Note:** Treat the complete token as a secret: it grants one-time login access and must only be transmitted over TLS. Putting the token in a URL, sending the email, and handling delivery is your application's job. OwlAuth does not send email.

### Password Recovery Flow

Recovery is for someone who cannot log in with their password. It is deliberately separate from magic-link login: a magic link _is_ a login credential, while a recovery token authorises exactly one thing, replacing the password, and grants no session. OwlAuth issues no bearer, access, refresh, or JWT token here.

```ts
const auth = await createAuthManager({
  adapter: new PostgresAdapter({
    postgresUrl: process.env.POSTGRES_URL!,
    userTableName: "users",
    magicLinkTableName: "magic_links",
    actionTokenTableName: "action_tokens" // Mongo: actionTokenCollectionName (required)
  }),
  authTypes: ["credentials", "magicLink", "recovery"],
  recovery: {
    // Called once per issued token. Enqueue the email; do not send it inline.
    deliver: ({ email, url, expiresAt }) =>
      mailQueue.enqueue("password-reset", { email, url, expiresAt }),
    baseUrl: "https://app.example.com/reset-password",
    tokenTtlMinutes: 15 // 5–60, default 15
  }
});

const requested = await auth.recovery.request("user@example.com");
// Always 202, "If an account exists for this email, recovery instructions have been sent."

const confirmed = await auth.recovery.confirm(tokenFromLink, "a-new-strong-password");
// 200 with { userId, magicLinksInvalidated }, or 400 for any unusable token
```

Recovery needs a table or collection to store tokens. Create it with the [migration](docs/migrations/ROOS-35-password-recovery.md) before enabling the flow. OwlAuth validates the schema at startup.

**`request(email)`** returns the same `202` result whether or not the address belongs to an account. It also gives that answer when the account's status does not permit recovery, or when storage or delivery fails. Each case is still distinguishable in the [audit trail](docs/AUDIT_EVENTS.md). The token reaches your application only through `deliver`, never in the result.

Every call waits at least a minimum duration (300 ms) before it resolves. Before that point every path does the same work: one user lookup and comparable hashing. Everything that depends on the address runs in the background, after `request()` has resolved: the audit event, and for a known account the status check, the token write and the `deliver` call. OwlAuth does not wait for `deliver` to finish, so a slow, stalled or synchronous callback, a slow audit sink or a slow token write does not lengthen the call. This narrows the timing difference between known and unknown addresses but does not remove every source of it: the user lookup and load on your process still vary. Whether your HTTP response has been sent by the time the background work starts depends on your framework. If `deliver` throws or rejects, the error is contained and reported as an audit event, and the result does not change. Enqueue the message in `deliver` so a failed send can be retried.

**`confirm(token, newPassword)`** checks, in this order:

1. The token is well formed, exists, is unused, is unexpired, and its secret matches the stored hash. Every failure here returns the same `400 Invalid or expired recovery token`.
2. The account's status still permits authentication, if [account identity state](#account-identity-state) is on. A blocked account gets the same `400`.
3. The new password passes the same policy as signup and `changePassword()`: maximum length, blocked terms, `zxcvbn` strength, and the Have I Been Pwned check, honouring `pwnedPasswordFailClosed`. A rejected password **leaves the token usable**, so the user can try again without a new email.
4. The token is spent with one atomic conditional write. Of two concurrent requests with the same token, exactly one succeeds. The other gets the invalid-token response.

On success OwlAuth replaces the password, retires the user's older recovery tokens, revokes their outstanding magic links, and emits `PASSWORD_RECOVERY_COMPLETED`. The token and password are never part of an event. If revoking magic links or writing the password fails, `confirm` returns a `500` and the password is unchanged. Every magic link issued before the password changed is revoked, including one issued while the confirmation is in progress.

- **PostgreSQL** does all of it in one transaction, holding the same per-user lock that issuing a new token takes. Before revoking links it also takes a per-user lock that magic-link issuance takes, so a link is either issued first and revoked, or waits until the new password is committed. A failed confirmation rolls back completely, so the same token can be used again.
- **MongoDB** has no multi-document transaction to rely on, so it revokes magic links before it writes the password and puts the token back if a later step fails. Each token carries a per-user issue number, kept in an `action_token_seq` field on the user document, and the password write succeeds only if the token is still the latest one issued. If a new token is issued while a confirmation is in progress, that confirmation gets the invalid-token `400` and only the new token works. The same password write increments a `magic_link_epoch` field on the user document, and each magic link records the epoch it was issued under (`issued_epoch`). A link from an earlier epoch is refused, so a link issued after the revocation step but before the password write cannot be used. OwlAuth reads the epoch from the primary when issuing or checking a link, even when the connection prefers secondary reads. This all holds across processes and managers sharing the database. If your users or magic-link collection has a validator that rejects unknown fields, allow `action_token_seq` and `magic_link_epoch` on users and `issued_epoch` on magic links.
- **Restoring the token on MongoDB is best-effort.** If putting the token back also fails, or the process stops between steps, the token stays spent even though the password was not changed, and the user has to request a new one.

**Magic links issued by another manager.** OwlAuth revokes magic links from the table or collection you name in `magicLinkTableName` / `magicLinkCollectionName`, even when this manager does not enable magic-link login. If a separate login manager uses the PostgreSQL default table (`magic_links`) and this manager enables recovery without `"magicLink"`, set `magicLinkTableName: "magic_links"` explicitly: without a name, nothing is revoked and `magicLinksInvalidated` is `false`. The guarantee about links issued during a confirmation needs every manager that issues links into the shared store to run a release with this coordination. Upgrade them together.

Tokens are `selector.verifier`. The 16-byte selector finds the row. The 32-byte verifier is stored only as a SHA-256 hash, bound to the `password_recovery` purpose. Requesting a new token supersedes every earlier one: only the newest token can change the password.

#### What your application owns

OwlAuth changes the password and nothing else. These are yours:

| Responsibility                  | Why OwlAuth leaves it to you                                                                                        |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| Sending the recovery email      | OwlAuth does not send email. `deliver` hands you the token and, when `baseUrl` is set, a ready-made URL.            |
| Rate limiting both endpoints    | Limit `request` per address and per client, and `confirm` per client. OwlAuth keeps no counters.                    |
| Revoking sessions               | OwlAuth holds no sessions. End them yourself after a successful `confirm`.                                          |
| Invalidating application tokens | Access and refresh tokens your application issued are unknown to OwlAuth. Revoke them after a successful `confirm`. |

#### Composing recovery into an application

Rate-limit first, call OwlAuth, and on success revoke sessions and tokens explicitly, in the same request, before you respond. Do not leave revocation to an audit-sink reaction: [events are best-effort](docs/AUDIT_EVENTS.md#timing-and-failure-behaviour).

> The Session Guard and Token Guard method names below are illustrative. Use the equivalent calls from the versions you have installed.

```ts
import express from "express";
import { sessionGuard } from "./session-guard"; // your Owl Session Guard instance
import { tokenGuard } from "./token-guard"; // your Owl Token Guard instance
import { recoveryRequestLimiter, recoveryConfirmLimiter } from "./rate-limits";

const app = express();
app.use(express.json());

app.post("/auth/recovery", recoveryRequestLimiter, async (req, res) => {
  const result = await auth.recovery.request(req.body.email, { correlationId: req.id });
  res.status(result.httpCode).json({ message: result.message });
});

app.post("/auth/recovery/confirm", recoveryConfirmLimiter, async (req, res) => {
  const result = await auth.recovery.confirm(req.body.token, req.body.newPassword, {
    correlationId: req.id
  });

  if (result.success) {
    // OwlAuth has changed the password and retired its own magic links.
    // Everything the application issued is the application's to end.
    await sessionGuard.revokeAllSessionsForUser(result.data.userId);
    await tokenGuard.revokeAllTokensForSubject(result.data.userId);
  }

  res.status(result.httpCode).json({ message: result.message });
});
```

Serve the page at `baseUrl` with `Referrer-Policy: no-referrer`, and have it `POST` the token to your confirm endpoint along with the new password. Do not redeem the token on the `GET` that opens the link: mail scanners follow links. The page should not log the URL.

### Email Verification Flow

Email verification proves that the user controls the mailbox on their local account. A verification token authorises exactly one thing: marking the address verified. Using one creates no session, and OwlAuth issues no bearer, access, refresh, or JWT token. Changing a user's email address is out of scope: it needs recent authentication and its own verification design.

It requires [account identity state](#account-identity-state), because the result is stored there (`email_verified_at`, and `status` moving from `pending_email_verification` to `active`). On PostgreSQL it also needs the action token table's `purpose` constraint widened; see the [migration](docs/migrations/ROOS-36-email-verification.md).

```ts
const auth = await createAuthManager({
  adapter: new PostgresAdapter({
    postgresUrl: process.env.POSTGRES_URL!,
    userTableName: "users",
    accountSecurityTableName: "account_security",
    actionTokenTableName: "action_tokens" // Mongo: actionTokenCollectionName (required)
  }),
  authTypes: ["credentials", "emailVerification"],
  accountSecurity: true,
  emailVerification: {
    // Called once per issued token. Enqueue the email; do not send it inline.
    deliver: async ({ email, url, expiresAt }) => {
      await mailQueue.enqueue("verify-email", { to: email, url, expiresAt });
    },
    baseUrl: "https://app.example/verify-email",
    // The only redirects request() accepts. Anything else is a 400.
    allowedRedirectUrls: ["https://app.example/welcome"],
    // New signups start as pending_email_verification and are sent a token.
    requireOnSignup: true,
    // Refuse unverified addresses for these flows.
    requireVerifiedEmailFor: ["login", "magicLink", "recovery"]
  }
});

// Resend. Always 202, whether or not the address exists or is already verified.
await auth.emailVerification.request("user@example.com", {
  redirectUrl: "https://app.example/welcome"
});

// 200 { userId, alreadyVerified }, or 400 for any unusable token
const result = await auth.emailVerification.confirm(tokenFromLink);
```

How it behaves:

1. `request(email)` returns the same `202` for every address after a minimum wait, as `recovery.request()` does. The account lookup, token write and `deliver` call run after it has resolved. No token is sent for an unknown address, a `disabled` account, or an address that is already verified. The real outcome is reported only in [audit events](docs/AUDIT_EVENTS.md).
2. The only error is a `redirectUrl` that is not exactly one of `allowedRedirectUrls`, compared after URL normalisation. It is rejected with `400 Redirect URL is not allowed.` before any lookup, so it says nothing about the address. Arbitrary caller-supplied redirects are never accepted. An accepted redirect is passed to `deliver` and added to the link as a `redirect` parameter.
3. Tokens are `selector.verifier`, with only a SHA-256 hash of the verifier stored, bound to the `email_verification` purpose. They expire after 60 minutes by default (`tokenTtlMinutes`, 5–1440). A new request supersedes earlier tokens.
4. `confirm(token)` spends the token and updates account state in one operation. PostgreSQL uses a single transaction. MongoDB uses a status-conditional single-document write, and puts the token back on a best-effort basis if that write fails. A `disabled` account is never marked verified: it gets the same `400` as a bad token, and the token is left unspent.

**The verified-email policy.** `requireVerifiedEmailFor` refuses accounts whose `email_verified_at` is not set:

| Flow          | What an unverified account gets                                                                                                                                   |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `"login"`     | `403 Email address not verified.`, returned only after the password is verified, so only someone who knows it learns this. A wrong password still gets the `401`. |
| `"magicLink"` | The usual neutral response from `request()` with no link minted; `verify()` and `consume()` refuse outstanding links with the generic `401`.                      |
| `"recovery"`  | The usual `202` from `request()` with nothing sent; `confirm()` refuses outstanding tokens with the generic `400` and leaves them unspent.                        |

The policy checks `email_verified_at`, not the status, so **existing `active` accounts are refused too** until they verify. Before switching it on for a populated database, either let those users verify through `request()`, or backfill `email_verified_at` for addresses you already trust (see the [migration](docs/migrations/ROOS-36-email-verification.md)). Setting `emailVerification` without `"emailVerification"` in `authTypes` is a startup error, because the policy would lock out accounts with no way to verify.

#### Composing verification into an application

OwlAuth does not send email and keeps no counters. Rate-limit the resend endpoint per address and per client with Owl Rate Limiter, and rate-limit `confirm` per client.

> The rate-limiter wiring below is illustrative. Use the equivalent calls from the version you have installed.

```ts
import { verifyRequestLimiter, verifyConfirmLimiter } from "./rate-limits"; // Owl Rate Limiter

app.post("/auth/verify-email/resend", verifyRequestLimiter, async (req, res) => {
  const result = await auth.emailVerification.request(req.body.email, {
    redirectUrl: req.body.redirectUrl,
    correlationId: req.id
  });
  res.status(result.httpCode).json({ message: result.message });
});

app.post("/auth/verify-email", verifyConfirmLimiter, async (req, res) => {
  const result = await auth.emailVerification.confirm(req.body.token, { correlationId: req.id });
  res.status(result.httpCode).json({ message: result.message });
});
```

Serve the page at `baseUrl` with `Referrer-Policy: no-referrer`, and have it `POST` the token to your confirm endpoint. Do not redeem the token on the `GET` that opens the link: mail scanners follow links. After a successful confirmation, send the user to the `redirect` parameter only if it is one of your own allow-listed URLs. OwlAuth only puts allow-listed values there, but the page receives the link from the user's browser.

## Configuration Options

### Shared Options

| Option                    | Type                                                                    | Purpose                                                                                                                                                                                                                                                                                                                                    |
| ------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `authTypes`               | `("credentials" \| "magicLink" \| "recovery" \| "emailVerification")[]` | Enables the supported auth flows. Defaults to credentials only.                                                                                                                                                                                                                                                                            |
| `recovery`                | `RecoveryOptions`                                                       | Required when `authTypes` includes `"recovery"`. `deliver` (required) receives each issued token; `baseUrl` builds a ready-made link; `tokenTtlMinutes` is 5–60, default 15.                                                                                                                                                               |
| `emailVerification`       | `EmailVerificationOptions`                                              | Required when `authTypes` includes `"emailVerification"`, and rejected otherwise. `deliver` (required); `baseUrl`; `allowedRedirectUrls`; `tokenTtlMinutes` (5–1440, default 60); `requireOnSignup` (default `false`); `requireVerifiedEmailFor` (`"login"`, `"magicLink"`, `"recovery"`; default none). Requires `accountSecurity: true`. |
| `blockedPasswords`        | `string[]`                                                              | Rejects passwords containing the user's email, username, or any supplied blocked terms.                                                                                                                                                                                                                                                    |
| `magicLinkBaseUrl`        | `string`                                                                | Base URL for magic link emails. When set, `request()` returns a ready-to-use URL in the format `{baseUrl}?token={token}`. When omitted, the raw token is returned for manual URL construction.                                                                                                                                             |
| `cryptoAdapter`           | `ICryptoAdapter`                                                        | Replaces the default bcrypt-based crypto implementation.                                                                                                                                                                                                                                                                                   |
| `customMaskingKeys`       | `string[]`                                                              | Adds case-insensitive keys to this manager's masking list. Not shared with other managers.                                                                                                                                                                                                                                                 |
| `auditSink`               | `AuditSink`                                                             | Receives this manager's typed authentication events: a function, an `{ emit }` object, or a logger with `audit()`. Defaults to the console. See [Audit Events](docs/AUDIT_EVENTS.md).                                                                                                                                                      |
| `onAuditSinkError`        | `(error, event) => void`                                                | Called when `auditSink` throws or rejects. Sink failures never change an auth result. Defaults to logging the failure.                                                                                                                                                                                                                     |
| `pwnedPasswordFailClosed` | `boolean`                                                               | Rejects signups, password changes, and recovery confirmations when the breached-password API cannot be reached.                                                                                                                                                                                                                            |
| `usernameValidator`       | `(username: string) => boolean`                                         | Overrides the default username validation rule. Default: `3–20 chars, alphanumeric + underscore only` (`/^[a-zA-Z0-9_]{3,20}$/`). Return `true` to accept, `false` to reject.                                                                                                                                                              |
| `accountSecurity`         | `boolean`                                                               | Enables account identity state. Denies authentication for `disabled` accounts and records new signups as `active` (or `pending_email_verification` with `emailVerification.requireOnSignup`). Requires the account security table or collection. Defaults to `false`.                                                                      |

> **Important:** The built-in adapters require database-level, non-partial, single-field unique indexes or constraints for both `email` and `username`. OwlAuth verifies those requirements while connecting. This is essential: application-level duplicate checks improve the user experience but cannot prevent concurrent signups from creating duplicate identities. Custom repositories must provide equivalent database-level uniqueness guarantees.

### Method-Level Options

- `signup()`: `blockedPasswords`, `pwnedPasswordFailClosed`, `correlationId`
- `login()`: `correlationId`
- `changePassword()`: `blockedPasswords`, `pwnedPasswordFailClosed`, `correlationId`
- `magicLink.request()`: `correlationId`
- `magicLink.verify()`: `correlationId`
- `magicLink.consume()`: `correlationId`
- `recovery.request()`: `correlationId`
- `recovery.confirm()`: `blockedPasswords`, `pwnedPasswordFailClosed`, `correlationId`
- `emailVerification.request()`: `redirectUrl`, `correlationId`
- `emailVerification.confirm()`: `correlationId`

## Response Model

Every public method returns the same envelope:

```ts
type AuthResult<T = unknown> =
  | { success: true; data: T; httpCode: number; message: string }
  | { success: false; data?: undefined; httpCode: number; message: string };
```

Result payloads are:

- `SignupResult`: `{ user: SafeUser }` — where `SafeUser = { id, email, username }`
- `LoginResult`: `{ user: SafeUser }`
- `ChangePasswordResult`: `{ user: SafeUser ; tokensInvalidated: boolean}`
- `RequestMagicLinkResult`: `string` — when `magicLinkBaseUrl` is configured: full URL `"{baseUrl}?token={rawToken}"` ready to embed in an email. Without `magicLinkBaseUrl`: the raw token for manual URL construction. Pass the complete raw token directly to `verify()` and `consume()`.
- `VerifyMagicLinkResult`: `{ isValid: boolean; userId: UserId; lookupKey: string; }`
- `ConsumeMagicLinkResult`: `{ userId: UserId }`
- `RequestRecoveryResult`: `null` — the result is identical for every address, so it carries nothing. The token arrives through `recovery.deliver`.
- `ConfirmRecoveryResult`: `{ userId: UserId; magicLinksInvalidated: boolean }`

`SafeUser` and `UserId` are exported directly from the package and can be imported for type annotations:

```ts
import type { SafeUser, UserId } from "@restingowlorg/owlauth";
```

## OWASP Alignment

Here's exactly what owlauth does, and where each decision comes from. Every control is traced back to the [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), [ASVS 5.0.0](https://owasp.org/www-project-application-security-verification-standard/), or [OWASP Top 10:2025](https://owasp.org/www-project-top-ten/).

### Password Security

| Control                   | What the library does                                                                                                                                                                                                                                  | OWASP reference                                                                                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Password strength scoring | Candidate passwords are scored with `@zxcvbn-ts/core` at signup and on every password change. Scores below 3 of 4 are rejected.                                                                                                                        | [Auth Cheat Sheet — Implement Proper Password Strength Controls](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls) |
| Breached password check   | The [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) is queried using the k-anonymity range method. Only the first 5 characters of the SHA-1 hash are transmitted; the raw password never leaves the process. | [Auth Cheat Sheet — Block previously breached passwords](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls)         |
| Context-aware blocking    | Passwords are rejected if they contain the user's email local part, username, or any caller-supplied blocked terms, preventing context-guessable passwords.                                                                                            | [NIST SP 800-63B § 5.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html), context-specific word verification                                                                              |
| Fail-closed breach check  | When `pwnedPasswordFailClosed: true`, a network error on the breach API causes the request to fail rather than silently pass.                                                                                                                          | Defense-in-depth, fail-safe defaults                                                                                                                                                         |

### Credential Storage

| Control                   | What the library does                                                                                                                                                 | OWASP reference                                                                                                                    |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Adaptive password hashing | Passwords are hashed with bcrypt at 10 salt rounds via the built-in `BcryptAdapter`.                                                                                  | [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), use bcrypt |
| Pluggable crypto adapter  | The `ICryptoAdapter` interface allows swapping the default bcrypt implementation for any alternative hashing or token strategy without changing the auth API surface. | ASVS 5.0, algorithm agility                                                                                                        |

### Authentication Logic

| Control                          | What the library does                                                                                                                                                                                                                                                                                                                                                              | OWASP reference                                                                                                                                                         |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Generic login error messages     | Login failure returns `"Invalid credentials."` regardless of whether the email is unknown or the password is wrong, preventing user enumeration. Magic link `request()` always returns `200` with a neutral message (`"If this email is registered, a magic link has been sent."`) regardless of whether the email exists, preventing email enumeration via the passwordless flow. | [Auth Cheat Sheet, Authentication and Error Messages](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages) |
| Current password re-verification | `changePassword()` requires the caller to supply and verify the current password before a new one is accepted, preventing silent takeover through a hijacked session.                                                                                                                                                                                                              | [Auth Cheat Sheet, Change Password Feature](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#change-password-feature)                     |

### Passwordless Authentication

| Control                                   | What the library does                                                                                                                                          | OWASP reference                                                                                                                                            |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cryptographically secure token generation | Magic link tokens are produced with `crypto.randomBytes(32)` from Node.js's built-in CSPRNG.                                                                   | [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), use a cryptographically random value |
| Token hashing at rest                     | The raw token is never stored. Only the SHA-256 hash of the token is persisted using a timing-safe comparison; the database contains no recoverable plaintext. | [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), hash tokens before storage           |
| Short expiry window                       | Tokens expire 15 minutes after issuance.                                                                                                                       | [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), use a short token lifetime           |
| Single-use with prior invalidation        | Requesting a new magic link immediately invalidates all previous active tokens for that user. Consumed tokens cannot be reused.                                | [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), single-use tokens                    |

### Password Recovery

| Control                         | What the library does                                                                                                                                                        | OWASP reference                                                                                                                                                             |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Consistent request response     | `recovery.request()` returns the same `202` message for known and unknown addresses, after a minimum duration, with address-dependent work moved after the result.           | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), return a consistent message                                 |
| Random, hashed, purpose-bound   | Tokens come from Node's CSPRNG. Only a SHA-256 hash of the secret half is stored, bound to the `password_recovery` purpose, so it cannot be redeemed through any other flow. | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), URL tokens                                                  |
| Short-lived and single-use      | Tokens expire after 15 minutes by default (5–60 configurable). Spending one is a single atomic conditional write, and a new request supersedes earlier tokens.               | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), single-use tokens that expire                               |
| Same password policy throughout | The new password passes the same length, blocked-term, strength, and breach checks as signup and password change.                                                            | [Auth Cheat Sheet — Password Strength Controls](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#implement-proper-password-strength-controls) |
| No automatic login              | A successful reset grants no session or token. Existing magic links are invalidated.                                                                                         | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), do not log the user in automatically                        |

### Email Verification

| Control                       | What the library does                                                                                                                                               | OWASP reference                                                                                                                                                         |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Consistent request response   | `emailVerification.request()` returns the same `202` for unknown, verified and unverified addresses, after a minimum duration, with account-specific work deferred. | [Auth Cheat Sheet, Authentication and Error Messages](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-and-error-messages) |
| Random, hashed, purpose-bound | Tokens come from Node's CSPRNG. Only a SHA-256 hash of the secret half is stored, bound to the `email_verification` purpose.                                        | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), URL tokens                                              |
| Short-lived and single-use    | Tokens expire after 60 minutes by default (5–1440 configurable). Confirmation spends the token and updates account state atomically.                                | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), single-use tokens that expire                           |
| No open redirects             | Only redirects on the configured allow-list are accepted; anything else is rejected with a `400`.                                                                   | [Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)                    |
| No automatic login            | Verifying an address grants no session or token.                                                                                                                    | [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), do not log the user in automatically                    |

### Security Logging and Audit Trail

| Control                    | What the library does                                                                                                                                                                                                                                                                                                                                                                                                             | OWASP reference                                                                                                                                                                                                                              |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Security event logging     | Every auth operation, signup, login, password change, and all magic link steps, emits a structured audit event with event type, email, outcome, and reason.                                                                                                                                                                                                                                                                       | [Auth Cheat Sheet, Logging and Monitoring](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#logging-and-monitoring); [A09:2025 Security Logging and Alerting Failures](https://owasp.org/www-project-top-ten/) |
| Sensitive field masking    | Events and logs redact values at keys containing `password`, `passwd`, `token`, `secret`, `authorization`, `cookie`, `apikey`, or `bearer`, ignoring case and separators. Bearer, Basic, and JWT-shaped values are masked under any key, including inside error messages and correlation IDs; opaque secrets with no recognisable shape cannot be detected. Callers can extend the key list per manager with `customMaskingKeys`. | ASVS 5.0, do not log sensitive data;[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)                                                                                                     |
| Correlation ID propagation | Every auth method accepts an optional `correlationId`. When supplied, it is included in all log output for that operation, enabling trace correlation with application-level logs.                                                                                                                                                                                                                                                | [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), include trace identifiers                                                                                                              |

## Security Notes

The table above covers what this library actually does. It's **not** an OWASP certification, and it won't make your app ASVS-compliant on its own. You still need to handle:

- TLS and secure transport
- secure email delivery for magic links, recovery and verification messages
- rate limiting, brute-force protection, and account lockout, including the email verification resend endpoint
- session management, including revoking sessions and application tokens after a password recovery
- CSRF defenses where relevant
- changing a user's email address, which needs recent authentication and re-verification
- MFA or passkeys if the risk model requires them
- authorization and role enforcement

## Roadmap

owlauth is part of a wider RestingOwl effort focused on building secure-by-default tooling for various technology stacks, not limited to Node.js.

Here's what's coming next:

- **More application stacks**: First-party integrations for Express, Fastify, NestJS, Next.js, and serverless Node runtimes
- **More data stores**: Additional adapters for MySQL, SQLite, DynamoDB, and other operationally common backends
- **Stronger auth options**: WebAuthn, passkeys, and TOTP-based MFA
- **Operational hardening**: Built-in rate limiting hooks, lockout strategies, and safer recovery patterns
- **Broader RestingOwl package family**: Adjacent packages for rate limiting, input sanitization, audit logging, secrets management, and CSRF protection

## Community

[![Website](https://img.shields.io/badge/restingowl.com-111827?style=flat-square&logo=googlechrome&logoColor=white)](https://restingowl.com/) [![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/showcase/restingowl/) [![GitHub](https://img.shields.io/badge/Source-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/restingowlorg/OwlAuth) [![Issues](https://img.shields.io/badge/Issues-GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/restingowlorg/OwlAuth/issues) [![Security Policy](https://img.shields.io/badge/Security_Policy-B91C1C?style=flat-square&logo=owasp&logoColor=white)](SECURITY.md) [![Contributing](https://img.shields.io/badge/Contributing-15803D?style=flat-square&logo=git&logoColor=white)](CONTRIBUTING.md)

## License

[MIT License](LICENSE)
