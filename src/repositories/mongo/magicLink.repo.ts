import { Collection, ObjectId, InsertOneResult } from "mongodb";
import { MagicLinkRepository, MagicLinkToken, UserId } from "../contracts";
import { IMongoMagicLinkDoc, IMongoUserDoc } from "../../infra/databases/mongo/types";

/**
 * When the users collection is supplied, each link records the user's `magic_link_epoch` at
 * issue time, and a link from an earlier epoch is treated as revoked. Password recovery
 * increments the epoch in the same single-document update that writes the password, so a
 * link issued before the password changed can never be used afterwards — even one whose
 * insert lands after recovery's own revocation sweep. No clocks are compared.
 */
export class MongoMagicLinkRepo implements MagicLinkRepository {
  private collection: Collection<IMongoMagicLinkDoc>;

  constructor(
    collection: Collection<IMongoMagicLinkDoc>,
    private readonly userCollection?: Collection<IMongoUserDoc>
  ) {
    this.collection = collection;
  }

  private static toToken(doc: IMongoMagicLinkDoc, usedAt: Date | null): MagicLinkToken {
    return {
      id: doc._id?.toString() || "",
      userId: doc.user_id.toString(),
      lookupKey: doc.lookup_key,
      tokenHash: doc.token_hash,
      expiresAt: doc.expires_at,
      usedAt,
      createdAt: doc.created_at
    };
  }

  private async currentEpoch(userId: ObjectId): Promise<number | undefined> {
    if (!this.userCollection) return undefined;
    // A lagging secondary can still return the epoch from before password recovery.
    const user = await this.userCollection.findOne(
      { _id: userId },
      { projection: { magic_link_epoch: 1 }, readPreference: "primary" }
    );
    return user?.magic_link_epoch ?? 0;
  }

  private async isSuperseded(doc: IMongoMagicLinkDoc): Promise<boolean> {
    const epoch = await this.currentEpoch(doc.user_id);
    return epoch !== undefined && (doc.issued_epoch ?? 0) < epoch;
  }

  /** Create a new magic link token */
  async create(token: {
    userId: UserId;
    lookupKey: string;
    tokenHash: string;
    expiresAt: Date;
    usedAt?: Date | null;
  }): Promise<MagicLinkToken> {
    const userObjectId = new ObjectId(token.userId);
    // Read before the insert: if recovery bumps the epoch in between, this link carries the
    // old value and is rejected, which is the safe outcome.
    const issuedEpoch = await this.currentEpoch(userObjectId);
    const now = new Date();

    const doc: Omit<IMongoMagicLinkDoc, "_id"> = {
      user_id: userObjectId,
      lookup_key: token.lookupKey,
      token_hash: token.tokenHash,
      expires_at: token.expiresAt,
      used_at: token.usedAt ?? null,
      created_at: now,
      updated_at: now,
      ...(issuedEpoch !== undefined ? { issued_epoch: issuedEpoch } : {})
    };

    const result: InsertOneResult<IMongoMagicLinkDoc> = await this.collection.insertOne(
      doc as unknown as IMongoMagicLinkDoc
    );

    return {
      id: result.insertedId.toString(),
      userId: token.userId,
      lookupKey: token.lookupKey,
      tokenHash: token.tokenHash,
      expiresAt: token.expiresAt,
      usedAt: token.usedAt ?? null,
      createdAt: now
    };
  }

  /**
   * Find token by its lookup key. A live link issued before the user's last password
   * recovery is reported as used, and marked used so later lookups agree.
   */
  async findByLookupKey(lookupKey: string): Promise<MagicLinkToken | null> {
    const doc = await this.collection.findOne({ lookup_key: lookupKey });
    if (!doc) return null;

    if (doc.used_at === null && (await this.isSuperseded(doc))) {
      const now = new Date();
      try {
        await this.collection.updateOne(
          { _id: doc._id, used_at: null },
          { $set: { used_at: now, updated_at: now } }
        );
      } catch {
        // The epoch check rejects this link regardless of whether the mark is stored.
      }
      return MongoMagicLinkRepo.toToken(doc, now);
    }

    return MongoMagicLinkRepo.toToken(doc, doc.used_at ?? null);
  }

  /**
   * Mark a token as used. The epoch is checked after the link is spent, so a recovery that
   * completes between the caller's lookup and this call still wins: the link is spent and
   * the consume is refused.
   */
  async consume(lookupKey: string): Promise<boolean> {
    const now = new Date();
    const doc = await this.collection.findOneAndUpdate(
      { lookup_key: lookupKey, used_at: null },
      { $set: { used_at: now, updated_at: now } },
      { returnDocument: "before" }
    );
    if (!doc) return false;

    return !(await this.isSuperseded(doc));
  }

  /** Delete existing tokens for a user */
  async deleteByUserId(userId: UserId): Promise<boolean> {
    const result = await this.collection.deleteMany({ user_id: new ObjectId(userId) });
    return result.deletedCount > 0;
  }

  /** Invalidate existing tokens for a user */
  async invalidateByUserId(userId: UserId): Promise<boolean> {
    try {
      const filter = { user_id: new ObjectId(userId), used_at: null };
      const result = await this.collection.updateMany(filter, {
        $set: { used_at: new Date(), updated_at: new Date() }
      });
      return result.acknowledged;
    } catch (err) {
      return false;
    }
  }
}
