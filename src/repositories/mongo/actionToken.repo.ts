import { Collection, Filter, ObjectId, UpdateFilter } from "mongodb";
import {
  ActionToken,
  ActionTokenPurpose,
  ActionTokenRepository,
  EmailVerificationCommitOutcome,
  RecoveryCommitOutcome,
  UserId
} from "../contracts";
import {
  IMongoAccountSecurityDoc,
  IMongoActionTokenDoc,
  IMongoMagicLinkDoc,
  IMongoUserDoc
} from "../../infra/databases/mongo/types";

/**
 * Coordination between issuance and confirmation lives in the database, not in this process,
 * so it holds for every repository instance and every process sharing the collections.
 *
 * Each issued token takes the next number from a per-user, per-purpose counter on the user
 * document (`action_token_seq.<purpose>`) and stores it as `issue_seq`. Confirmation writes
 * the password with a filter requiring the counter to still equal the token's number. MongoDB
 * applies a single-document update atomically, so the check and the password write cannot be
 * separated: once a newer token has been issued, an older one can no longer change the
 * password, even if it was consumed first.
 */
export class MongoActionTokenRepo implements ActionTokenRepository {
  private collection: Collection<IMongoActionTokenDoc>;

  constructor(
    collection: Collection<IMongoActionTokenDoc>,
    private readonly userCollection: Collection<IMongoUserDoc>,
    private readonly mlCollection?: Collection<IMongoMagicLinkDoc>,
    private readonly accountSecurityCollection?: Collection<IMongoAccountSecurityDoc>
  ) {
    this.collection = collection;
  }

  private static seqField(purpose: ActionTokenPurpose): string {
    return `action_token_seq.${purpose}`;
  }

  /** Live tokens issued before `issueSeq`. Tokens without a number count as older. */
  private static issuedBefore(issueSeq: number | undefined): Filter<IMongoActionTokenDoc> {
    if (issueSeq === undefined) return { issue_seq: { $exists: false } };
    return { $or: [{ issue_seq: { $lt: issueSeq } }, { issue_seq: { $exists: false } }] };
  }

  private static parseUserId(userId: UserId): ObjectId | null {
    try {
      return new ObjectId(userId);
    } catch {
      return null;
    }
  }

  private static toToken(doc: IMongoActionTokenDoc): ActionToken {
    return {
      id: doc._id?.toString() || "",
      userId: doc.user_id.toString(),
      // Every lookup filters on `purpose`, so a document only reaches here carrying the
      // purpose it was asked for. No collection validator is required for that guarantee.
      purpose: doc.purpose as ActionTokenPurpose,
      selector: doc.selector,
      tokenHash: doc.token_hash,
      expiresAt: doc.expires_at,
      usedAt: doc.used_at ?? null,
      createdAt: doc.created_at
    };
  }

  async create(input: {
    userId: UserId;
    purpose: ActionTokenPurpose;
    selector: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<ActionToken> {
    const userObjectId = MongoActionTokenRepo.parseUserId(input.userId);
    if (!userObjectId) {
      throw new Error(`[Auth:MongoActionTokenRepo] '${input.userId}' is not a valid user id`);
    }

    return this.insertToken(input, userObjectId);
  }

  private async insertToken(
    input: {
      userId: UserId;
      purpose: ActionTokenPurpose;
      selector: string;
      tokenHash: string;
      expiresAt: Date;
    },
    userObjectId: ObjectId,
    issueSeq?: number
  ): Promise<ActionToken> {
    const now = new Date();

    const doc: Omit<IMongoActionTokenDoc, "_id"> = {
      user_id: userObjectId,
      purpose: input.purpose,
      selector: input.selector,
      token_hash: input.tokenHash,
      expires_at: input.expiresAt,
      used_at: null,
      created_at: now,
      updated_at: now,
      ...(issueSeq !== undefined ? { issue_seq: issueSeq } : {})
    };

    const result = await this.collection.insertOne(doc as unknown as IMongoActionTokenDoc);

    if (!result.acknowledged) {
      throw new Error("[Auth:MongoActionTokenRepo] Failed to create action token");
    }

    return {
      id: result.insertedId.toString(),
      userId: input.userId,
      purpose: input.purpose,
      selector: input.selector,
      tokenHash: input.tokenHash,
      expiresAt: input.expiresAt,
      usedAt: null,
      createdAt: now
    };
  }

  async findBySelector(selector: string, purpose: ActionTokenPurpose): Promise<ActionToken | null> {
    const doc = await this.collection.findOne({ selector, purpose });
    if (!doc) return null;

    return MongoActionTokenRepo.toToken(doc);
  }

  /**
   * One conditional updateOne, so the server decides the winner.
   *
   * MongoDB applies a single-document update atomically, and `used_at: null` is part of the
   * same filter, so of two concurrent callers exactly one gets `modifiedCount > 0`. Unlike
   * PostgreSQL's `NOW()`, the expiry bound here is this process's clock — the filter is
   * defence in depth rather than the only expiry check, and the service checks expiry too.
   */
  async consume(selector: string, purpose: ActionTokenPurpose): Promise<boolean> {
    const now = new Date();
    const result = await this.collection.updateOne(
      { selector, purpose, used_at: null, expires_at: { $gt: now } },
      { $set: { used_at: now, updated_at: now } }
    );

    return result.modifiedCount > 0;
  }

  /**
   * Take the next issue number, insert the token carrying it, then retire older tokens.
   *
   * The number, not the retirement, is what supersedes: `commitRecovery` accepts only the
   * latest one. Two concurrent issuances may both leave a token marked unused (each retires
   * only tokens numbered below its own), but only the higher-numbered one can be redeemed.
   * Retiring older tokens is therefore housekeeping, and its failure does not fail issuance.
   */
  async createSuperseding(input: {
    userId: UserId;
    purpose: ActionTokenPurpose;
    selector: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<ActionToken | null> {
    const userObjectId = MongoActionTokenRepo.parseUserId(input.userId);
    if (!userObjectId) return null;

    let issueSeq: number;
    let token: ActionToken;
    try {
      const counter = await this.userCollection.findOneAndUpdate(
        { _id: userObjectId },
        {
          $inc: { [MongoActionTokenRepo.seqField(input.purpose)]: 1 }
        } as UpdateFilter<IMongoUserDoc>,
        { returnDocument: "after", projection: { action_token_seq: 1 } }
      );
      const seq = counter?.action_token_seq?.[input.purpose];
      if (typeof seq !== "number") return null;
      issueSeq = seq;

      token = await this.insertToken(input, userObjectId, issueSeq);
    } catch {
      return null;
    }

    try {
      const now = new Date();
      await this.collection.updateMany(
        {
          user_id: userObjectId,
          purpose: input.purpose,
          used_at: null,
          ...MongoActionTokenRepo.issuedBefore(issueSeq)
        },
        { $set: { used_at: now, updated_at: now } }
      );
    } catch {
      // The older tokens can no longer change the password; they just stay marked unused.
    }

    return token;
  }

  async invalidateByUserId(userId: UserId, purpose: ActionTokenPurpose): Promise<boolean> {
    try {
      const now = new Date();
      const result = await this.collection.updateMany(
        { user_id: new ObjectId(userId), purpose, used_at: null },
        { $set: { used_at: now, updated_at: now } }
      );
      return result.acknowledged;
    } catch {
      return false;
    }
  }

  /**
   * Consume → revoke magic links → write the password if this token is still the latest →
   * retire older tokens.
   *
   * There is no multi-document transaction, so the steps are ordered to keep every failure
   * safe. Links are revoked before the password is written, so no failure leaves a changed
   * password with live links; a password write that fails after revocation only signs the
   * user out of those links.
   *
   * A link inserted after that revocation sweep but before the password write is covered by
   * the epoch: the password write also increments `magic_link_epoch` on the user document in
   * the same atomic update, and `MongoMagicLinkRepo` refuses any link issued under an earlier
   * epoch. The password and the link cut-off therefore change together.
   *
   * Restoring the token is best-effort. If revocation or the password write fails, the token
   * is put back so the user can retry. If putting it back also fails, or the process stops
   * between steps, the token stays spent and the user must request a new one. The one case
   * this ordering cannot settle is a password write the server applied but whose
   * acknowledgement was lost.
   *
   * The password write carries the issue-number check (see the class comment), so a token
   * superseded after it was consumed returns `already_used` and changes nothing.
   */
  async commitRecovery(input: {
    selector: string;
    purpose: ActionTokenPurpose;
    userId: UserId;
    passwordHash: string;
  }): Promise<RecoveryCommitOutcome> {
    // Checked before anything is written, so a malformed id cannot spend the token.
    const userObjectId = MongoActionTokenRepo.parseUserId(input.userId);
    if (!userObjectId) return { ok: false, reason: "password_update_failed" };

    const now = new Date();

    let token: IMongoActionTokenDoc | null;
    try {
      token = await this.collection.findOneAndUpdate(
        {
          selector: input.selector,
          purpose: input.purpose,
          used_at: null,
          expires_at: { $gt: now }
        },
        { $set: { used_at: now, updated_at: now } },
        { returnDocument: "before" }
      );
    } catch {
      return { ok: false, reason: "password_update_failed" };
    }
    if (!token) return { ok: false, reason: "already_used" };

    const restore = () => this.restoreToken(input.selector, input.purpose, now);

    if (this.mlCollection) {
      try {
        await this.mlCollection.updateMany(
          { user_id: userObjectId, used_at: null },
          { $set: { used_at: now, updated_at: now } }
        );
      } catch {
        await restore();
        return { ok: false, reason: "revocation_failed" };
      }
    }

    const seqField = MongoActionTokenRepo.seqField(input.purpose);
    const stillLatest =
      token.issue_seq === undefined
        ? { [seqField]: { $exists: false } }
        : { [seqField]: token.issue_seq };

    try {
      const updated = await this.userCollection.updateOne(
        { _id: userObjectId, ...stillLatest } as Filter<IMongoUserDoc>,
        {
          $set: { password: input.passwordHash, updated_at: now },
          $inc: { magic_link_epoch: 1 }
        } as UpdateFilter<IMongoUserDoc>
      );

      if (updated.matchedCount === 0) {
        // Either the account is gone or a newer token was issued after this one was
        // consumed. A superseded token stays spent: only the newer one may set a password.
        const accountExists =
          (await this.userCollection.countDocuments({ _id: userObjectId }, { limit: 1 })) > 0;
        if (accountExists) return { ok: false, reason: "already_used" };

        await restore();
        return { ok: false, reason: "password_update_failed" };
      }
    } catch {
      await restore();
      return { ok: false, reason: "password_update_failed" };
    }

    // Housekeeping: older tokens can no longer change the password anyway. A token issued
    // after this confirmation has a higher number and is left alone.
    try {
      await this.collection.updateMany(
        {
          user_id: userObjectId,
          purpose: input.purpose,
          used_at: null,
          ...MongoActionTokenRepo.issuedBefore(token.issue_seq)
        },
        { $set: { used_at: now, updated_at: now } }
      );
    } catch {
      // Nothing to undo; the recovery itself succeeded.
    }

    return { ok: true, magicLinksInvalidated: this.mlCollection !== undefined };
  }

  /**
   * Consume → mark the account verified → retire the user's other verification tokens.
   *
   * Each write is a single-document atomic update. The account update is conditional on the
   * status being `pending_email_verification` or `active`, so a `disabled` account, or one
   * disabled between the token check and this write, is never marked verified. An existing
   * `email_verified_at` is kept. If the account update does not apply or fails, the token is
   * put back so the user can retry; that restore is best-effort, as in `commitRecovery`.
   */
  async commitEmailVerification(input: {
    selector: string;
    purpose: ActionTokenPurpose;
    userId: UserId;
  }): Promise<EmailVerificationCommitOutcome> {
    const accountSecurity = this.accountSecurityCollection;
    const userObjectId = MongoActionTokenRepo.parseUserId(input.userId);
    if (!accountSecurity || !userObjectId) return { ok: false, reason: "update_failed" };

    const now = new Date();

    let token: IMongoActionTokenDoc | null;
    try {
      token = await this.collection.findOneAndUpdate(
        {
          selector: input.selector,
          purpose: input.purpose,
          user_id: userObjectId,
          used_at: null,
          expires_at: { $gt: now }
        },
        { $set: { used_at: now, updated_at: now } },
        { returnDocument: "before" }
      );
    } catch {
      return { ok: false, reason: "update_failed" };
    }
    if (!token) return { ok: false, reason: "already_used" };

    let before: IMongoAccountSecurityDoc | null;
    try {
      before = await accountSecurity.findOneAndUpdate(
        { user_id: userObjectId, status: { $in: ["pending_email_verification", "active"] } },
        [
          {
            $set: {
              status: "active",
              email_verified_at: { $ifNull: ["$email_verified_at", now] },
              updated_at: now
            }
          }
        ],
        { returnDocument: "before" }
      );
    } catch {
      await this.restoreToken(input.selector, input.purpose, now);
      return { ok: false, reason: "update_failed" };
    }

    if (!before) {
      await this.restoreToken(input.selector, input.purpose, now);
      return { ok: false, reason: "not_permitted" };
    }

    try {
      await this.collection.updateMany(
        { user_id: userObjectId, purpose: input.purpose, used_at: null },
        { $set: { used_at: now, updated_at: now } }
      );
    } catch {
      // Housekeeping: the account is verified, so the remaining tokens have nothing to do.
    }

    return {
      ok: true,
      previousStatus: before.status as "pending_email_verification" | "active",
      alreadyVerified: before.email_verified_at !== null && before.email_verified_at !== undefined
    };
  }

  /**
   * Undo this call's consume so the user can retry. Matching the exact `used_at` it wrote
   * means a token retired by anything else in the meantime is never revived.
   */
  private async restoreToken(
    selector: string,
    purpose: ActionTokenPurpose,
    consumedAt: Date
  ): Promise<void> {
    try {
      await this.collection.updateOne(
        { selector, purpose, used_at: consumedAt },
        { $set: { used_at: null, updated_at: new Date() } }
      );
    } catch {
      // The token stays spent and the user requests a new one; the password was not changed.
    }
  }
}
