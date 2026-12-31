# Migration — Email Verification (ROOS-36)

Lets the action token store hold email verification tokens.

When `"emailVerification"` is not in `authTypes`, **no migration is required**. A database
migrated only for password recovery (ROOS-35) keeps starting up after this release: owlauth
now requires the `purpose` constraint to permit the purposes you have _enabled_, and nothing
it does not know, rather than exactly every purpose it knows.

Email verification also requires account identity state (`accountSecurity: true`, see
[ROOS-34](ROOS-34-account-identity-state.md)), because the result is stored there. No new
columns are needed: it writes the existing `status` and `email_verified_at`.

## What changes

| Store                                | Change                                                                                 |
| ------------------------------------ | -------------------------------------------------------------------------------------- |
| `action_tokens.purpose`              | Must also permit `'email_verification'` (PostgreSQL only; MongoDB needs no constraint) |
| `account_security.status`            | No schema change. Confirmation moves `pending_email_verification` to `active`          |
| `account_security.email_verified_at` | No schema change. Set on confirmation, and kept if it was already set                  |

If you have not run the [ROOS-35 migration](ROOS-35-password-recovery.md), create the action
token table from it first, with the widened constraint below.

## Order of operations

1. Run the migration below.
2. Decide what happens to existing accounts (see [Existing accounts](#existing-accounts)).
3. Deploy the release that adds `"emailVerification"` to `authTypes` and sets
   `emailVerification.deliver`.

Enabling email verification before the constraint is widened fails at startup, because owlauth
validates the schema while connecting.

---

## PostgreSQL

### Up

With a CHECK constraint, as created by the ROOS-35 migration:

```sql
-- Find the constraint's name if you did not name it yourself.
SELECT conname, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid = 'public.action_tokens'::regclass AND contype = 'c';

BEGIN;
ALTER TABLE public.action_tokens DROP CONSTRAINT action_tokens_purpose_check;
ALTER TABLE public.action_tokens
  ADD CONSTRAINT action_tokens_purpose_check
  CHECK (purpose IN ('password_recovery', 'email_verification'));
COMMIT;
```

With a native enum type:

```sql
ALTER TYPE action_token_purpose ADD VALUE 'email_verification';
```

Adjust `public` and `action_tokens` to your `actionTokenSchema` and `actionTokenTableName`.

owlauth validates at startup that the constraint permits every purpose your enabled flows
issue (`password_recovery` for `"recovery"`, `email_verification` for `"emailVerification"`)
and no value outside those two. A constraint combined with a predicate on another column is
still rejected.

### Down

Only after email verification is turned off (see [Rollback](#rollback)):

```sql
BEGIN;
DELETE FROM public.action_tokens WHERE purpose = 'email_verification';
ALTER TABLE public.action_tokens DROP CONSTRAINT action_tokens_purpose_check;
ALTER TABLE public.action_tokens
  ADD CONSTRAINT action_tokens_purpose_check
  CHECK (purpose IN ('password_recovery'));
COMMIT;
```

PostgreSQL cannot drop a value from an enum type. With an enum, leave the value in place: it is
harmless once the flow is off.

---

## MongoDB

### Up

Nothing is required. `purpose` needs no constraint: every lookup filters on it, so a document
with an unknown purpose is never matched. Email verification uses the same
`actionTokenCollectionName` as recovery, and that name is now required when either flow is
enabled.

If you added the optional `$jsonSchema` validator from the ROOS-35 migration, widen its
`purpose` enum:

```js
db.runCommand({
  collMod: "action_tokens",
  validator: {
    $jsonSchema: {
      bsonType: "object",
      required: ["user_id", "purpose", "selector", "token_hash", "expires_at", "used_at"],
      properties: {
        user_id: { bsonType: "objectId" },
        purpose: { enum: ["password_recovery", "email_verification"] },
        selector: { bsonType: "string" },
        token_hash: { bsonType: "string" },
        expires_at: { bsonType: "date" },
        used_at: { bsonType: ["date", "null"] }
      }
    }
  },
  validationLevel: "strict",
  validationAction: "error"
});
```

Confirmation updates the account security document with an aggregation-pipeline update, so it
keeps an existing `email_verified_at`. The account security validator from ROOS-34 already
allows every value it writes.

### Down

```js
db.action_tokens.deleteMany({ purpose: "email_verification" });
```

---

## Existing accounts

Accounts created before this release have `email_verified_at` set to `NULL`, including every
`active` one. That matters only if you set `requireVerifiedEmailFor`: **the policy checks
`email_verified_at`, so it refuses those accounts until they verify.**

Choose one before enabling the policy:

- **Let users verify.** Leave the column `NULL` and have your application call
  `emailVerification.request(email)` when a refused user asks for a link. Login refusals are a
  `403 Email address not verified.`, so the application can offer that.
- **Trust addresses you have already verified another way.** Backfill the column for those
  accounts only. Do not backfill addresses you have never verified: that defeats the policy.

```sql
-- PostgreSQL: mark accounts verified that your application already verified elsewhere.
UPDATE public.account_security AS s
SET email_verified_at = NOW(), updated_at = NOW()
FROM public.users AS u
WHERE s.user_id = u.id
  AND s.email_verified_at IS NULL
  AND s.status IN ('active', 'pending_email_verification')
  AND u.id IN (/* ids your application has verified */);
```

```js
// MongoDB
db.account_security.updateMany(
  {
    email_verified_at: null,
    status: { $in: ["active", "pending_email_verification"] },
    user_id: {
      $in: [
        /* ObjectIds your application has verified */
      ]
    }
  },
  { $set: { email_verified_at: new Date(), updated_at: new Date() } }
);
```

Backfilling only sets the timestamp, and leaves `status` unchanged. A `pending_email_verification`
account backfilled this way still authenticates (pending is permitted), but stays pending until
it confirms a token or your application updates its status.

## Rollback

Reverse the deployment before reversing the schema:

1. Deploy a release with `"emailVerification"` removed from `authTypes`, and without the
   `emailVerification` options (they are rejected when the flow is off). The policy stops
   applying immediately, so refused accounts can sign in again.
2. Only then run the `Down` statements above.

Accounts left in `pending_email_verification` keep authenticating after rollback, because that
status permits authentication without the policy. Verification links already sent stop
working once the flow is off.
