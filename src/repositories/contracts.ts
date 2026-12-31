export type UserId = string;

export type SafeUser = {
  id: string;
  email: string;
  username: string;
};

export type User = {
  id: string;
  email: string;
  username: string;
  password: string;
};

export type MagicLinkToken = {
  id: string;
  userId: string;
  lookupKey: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
};

/**
 * What a stored action token authorises. A token is bound to exactly one purpose, and the
 * purpose is part of every lookup, so a token minted for one action cannot be spent on
 * another even if its row is found.
 *
 * These are local authentication actions only. An action token is never an application
 * credential: it is not a bearer, access, refresh or JWT token, and it grants nothing until
 * it is exchanged through the flow that issued it.
 */
export type ActionTokenPurpose = "password_recovery" | "email_verification";

/**
 * Every valid purpose. Kept beside the type so the two cannot drift, and used to validate
 * the datastore constraint that restricts the stored column.
 */
export const ACTION_TOKEN_PURPOSES: readonly ActionTokenPurpose[] = [
  "password_recovery",
  "email_verification"
];

/**
 * A single-use token for a local authentication action.
 *
 * `selector` is stored in the clear and identifies the row; `tokenHash` is the hash of the
 * secret half, which is never stored. Finding a row therefore proves nothing — the secret
 * still has to verify against the hash.
 */
export type ActionToken = {
  id: string;
  userId: UserId;
  purpose: ActionTokenPurpose;
  selector: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
};

/**
 * Result of a full recovery commit that spans the action token, user password, and magic
 * links tables. `ok: true` means every write succeeded. Every `ok: false` outcome means the
 * password was NOT changed, on every adapter, so the service can answer each one the same
 * way whichever store is behind it:
 *
 * - `already_used`           — the token was already spent or has expired
 * - `password_update_failed` — the password could not be written
 * - `revocation_failed`      — the user's magic links could not be revoked, so the password
 *                              was deliberately left unchanged
 *
 * For the two failure reasons the token is left usable where the adapter can guarantee it,
 * so the user can retry; see each implementation for its guarantee.
 */
export type RecoveryCommitOutcome =
  | { ok: true; magicLinksInvalidated: boolean }
  | { ok: false; reason: "already_used" | "password_update_failed" | "revocation_failed" };

/**
 * Result of an email verification commit, which spans the action token and the account
 * security record. Every `ok: false` outcome means the account was NOT marked verified.
 *
 * - `already_used`  — the token was already spent, superseded or has expired
 * - `not_permitted` — the account has no state record, or its status may not be verified
 *                     (for example `disabled`)
 * - `update_failed` — the account state could not be written
 *
 * `previousStatus` is the status before the commit. `alreadyVerified` is true when the
 * account already had `email_verified_at` set, in which case that timestamp is kept.
 */
export type EmailVerificationCommitOutcome =
  | { ok: true; previousStatus: AccountStatus; alreadyVerified: boolean }
  | { ok: false; reason: "already_used" | "not_permitted" | "update_failed" };

/**
 * Optional store for single-use action tokens. Required only by the flows that issue them,
 * such as password recovery.
 */
export interface ActionTokenRepository {
  create(input: {
    userId: UserId;
    purpose: ActionTokenPurpose;
    selector: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<ActionToken>;

  findBySelector(selector: string, purpose: ActionTokenPurpose): Promise<ActionToken | null>;

  /**
   * Spend the token, as one atomic conditional write.
   *
   * Marks it used only if it is currently unused and unexpired, and reports whether this
   * call was the one that did so. The unused condition is part of the same write, so two
   * concurrent callers cannot both be told yes — which is what stops a token being redeemed
   * twice. Implementations judge expiry with whichever clock they can read atomically, so
   * callers must not rely on it alone; the service checks expiry itself as well.
   */
  consume(selector: string, purpose: ActionTokenPurpose): Promise<boolean>;

  /**
   * Issue a new token of `purpose` for the user, superseding every earlier one: after this
   * returns, only the new token can be redeemed through `commitRecovery`.
   *
   * PostgreSQL retires the earlier tokens and inserts the new one in one transaction, under a
   * per-user advisory lock. MongoDB gives each token the next number from a per-user counter
   * held on the user document, and `commitRecovery` accepts only the token holding the latest
   * number. That rule holds across processes and repository instances, even if two concurrent
   * issuances both leave a token marked unused.
   *
   * Returns `null` if the token could not be stored, so the service can bail out cleanly.
   */
  createSuperseding(input: {
    userId: UserId;
    purpose: ActionTokenPurpose;
    selector: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<ActionToken | null>;

  /** Mark every outstanding token of this purpose for the user as used. */
  invalidateByUserId(userId: UserId, purpose: ActionTokenPurpose): Promise<boolean>;

  /**
   * Atomically consume the token, revoke the user's magic links, update their password, and
   * retire their other outstanding tokens of the same purpose.
   *
   * PostgreSQL: every write runs inside one transaction that also takes the same advisory
   * lock used by `createSuperseding`. This serializes confirmations with new issuances for the
   * same user+purpose, closing the window where a new token could be issued and a second
   * confirmation land after the first one consumes its token but before it saves the password.
   * If any step fails the transaction rolls back: the token is NOT spent and the password is
   * NOT changed, so the user can retry. Revocation first takes the per-user lock that
   * magic-link issuance takes, so no link can be committed between revocation and commit.
   *
   * MongoDB: the password write is conditional on the token still holding the user's latest
   * issue number, checked in the same single-document update. A token issued after this one
   * was consumed therefore makes this call fail with `already_used` instead of letting both
   * confirmations write a password. That holds across processes and repository instances.
   * Magic links are revoked before the password is written, so no failure can leave a
   * changed password with live links. The password write also increments the user's
   * `magic_link_epoch`, so a link issued after the revocation step is refused when used. If
   * revocation or the password write fails for any other reason, the token is put back so the
   * user can retry; that restore is best-effort. Only tokens issued before this one are
   * retired, so a token requested after this confirmation stays usable.
   *
   * `magicLinksInvalidated` in the success outcome is true when a magic-link store is
   * configured and the revocation query ran without error (even if zero rows were affected).
   */
  commitRecovery(input: {
    selector: string;
    purpose: ActionTokenPurpose;
    userId: UserId;
    passwordHash: string;
  }): Promise<RecoveryCommitOutcome>;

  /**
   * Atomically consume an email verification token and mark the account verified: set
   * `email_verified_at` (kept if already set) and move `pending_email_verification` to
   * `active`. Any other status, or a missing state record, is `not_permitted` and changes
   * nothing. The user's other outstanding tokens of this purpose are retired.
   *
   * PostgreSQL runs every write in one transaction under the same per-user advisory lock as
   * `createSuperseding`, and rolls back on any failure. MongoDB consumes the token, then
   * updates the single account-state document with a status-conditional write, and puts the
   * token back (best-effort) if that write does not apply. Requires the adapter to have been
   * given the account security store; without it the outcome is `update_failed`.
   */
  commitEmailVerification(input: {
    selector: string;
    purpose: ActionTokenPurpose;
    userId: UserId;
  }): Promise<EmailVerificationCommitOutcome>;
}

/**
 * Durable account policy state.
 *
 * `disabled` is an administrative decision that denies authentication until it is reversed.
 * It is not a temporary brute-force lockout: OwlAuth stores no failed-attempt counters,
 * source addresses, or lockout timers. Apply throttling at the endpoint instead.
 */
export type AccountStatus = "active" | "pending_email_verification" | "disabled";

/**
 * Every valid account status. Kept beside the type so the two cannot drift. Used to
 * validate the datastore constraint that restricts the stored column.
 */
export const ACCOUNT_STATUSES: readonly AccountStatus[] = [
  "active",
  "pending_email_verification",
  "disabled"
];

export type AccountSecurityRecord = {
  userId: UserId;
  status: AccountStatus;
  emailVerifiedAt: Date | null;
  updatedAt: Date;
};

export interface CreateUserInput {
  email: string;
  passwordHash: string;
  username: string;
}

/**
 * Raised by a repository when a database uniqueness constraint rejects a user create.
 * Services use this to return a safe conflict response when concurrent signups race.
 */
export class DuplicateUserError extends Error {
  constructor() {
    super("A user with this email or username already exists");
    this.name = "DuplicateUserError";
  }
}

/**
 * Raised by a repository when an account security record already exists for a user.
 *
 * Provisioning is idempotent and can be attempted concurrently — two retries of the same
 * failed signup race each other — so the unique `user_id` constraint rejecting the second
 * write means the record is present, which is the desired outcome rather than a failure.
 */
export class AccountSecurityRecordExistsError extends Error {
  constructor() {
    super("An account security record already exists for this user");
    this.name = "AccountSecurityRecordExistsError";
  }
}

export type AuthDB = {
  userRepo: UserRepository;
  magicLinkRepo?: MagicLinkRepository;
  accountSecurityRepo?: AccountSecurityRepository;
  actionTokenRepo?: ActionTokenRepository;
  close: () => Promise<void>;
};

export interface UserRepository {
  create(input: CreateUserInput): Promise<SafeUser>;
  findByEmail(email: string): Promise<SafeUser | null>;
  findById(id: UserId): Promise<SafeUser | null>;
  findByUsername?(username: string): Promise<SafeUser | null>;
  findWithPasswordByEmail(email: string): Promise<User | null>;
  findWithPasswordById(id: UserId): Promise<User | null>;
  updatePassword(userId: UserId, passwordHash: string): Promise<boolean>;
}

/**
 * Optional store for account identity state. When it is absent, OwlAuth applies no
 * account-status policy and behaves exactly as it does without the feature.
 */
export interface AccountSecurityRepository {
  create(input: {
    userId: UserId;
    status: AccountStatus;
    emailVerifiedAt?: Date | null;
  }): Promise<AccountSecurityRecord>;

  findByUserId(userId: UserId): Promise<AccountSecurityRecord | null>;
}

export interface MagicLinkRepository {
  create(data: {
    userId: UserId;
    lookupKey: string;
    tokenHash: string;
    expiresAt: Date;
    usedAt?: Date | null;
  }): Promise<MagicLinkToken>;

  findByLookupKey(lookupKey: string): Promise<MagicLinkToken | null>;
  consume(lookupKey: string): Promise<boolean>;
  invalidateByUserId(userId: UserId): Promise<boolean>;
  deleteByUserId(userId: UserId): Promise<boolean>;
}
