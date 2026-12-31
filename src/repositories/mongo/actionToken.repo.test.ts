import { Collection, ObjectId } from "mongodb";
import { MongoActionTokenRepo } from "./actionToken.repo";
import {
  IMongoAccountSecurityDoc,
  IMongoActionTokenDoc,
  IMongoMagicLinkDoc,
  IMongoUserDoc
} from "../../infra/databases/mongo/types";

type Filter = Partial<Record<keyof IMongoActionTokenDoc, unknown>>;
type Update = { $set: Partial<IMongoActionTokenDoc> };

describe("MongoActionTokenRepo", () => {
  const insertOne = jest.fn<Promise<unknown>, [IMongoActionTokenDoc]>();
  const findOne = jest.fn<Promise<unknown>, [Filter]>();
  const updateOne = jest.fn<Promise<unknown>, [Filter, Update]>();
  const updateMany = jest.fn<Promise<unknown>, [Filter, Update]>();
  const findOneAndUpdate = jest.fn<Promise<unknown>, [Filter, Update, unknown]>();

  const collection = {
    insertOne,
    findOne,
    updateOne,
    updateMany,
    findOneAndUpdate
  } as unknown as Collection<IMongoActionTokenDoc>;

  const userFindOneAndUpdate = jest.fn<Promise<unknown>, [unknown, unknown, unknown]>();
  const userUpdateOne = jest.fn<Promise<unknown>, [Record<string, unknown>, unknown]>();
  const userCountDocuments = jest.fn<Promise<number>, [unknown, unknown]>();

  const userCollection = {
    findOneAndUpdate: userFindOneAndUpdate,
    updateOne: userUpdateOne,
    countDocuments: userCountDocuments
  } as unknown as Collection<IMongoUserDoc>;

  const repo = new MongoActionTokenRepo(collection, userCollection);

  const userId = new ObjectId().toHexString();
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000);

  const input = {
    userId,
    purpose: "password_recovery" as const,
    selector: "sel",
    tokenHash: "hash",
    expiresAt
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe("create", () => {
    it("stores the user id as an ObjectId and returns the token", async () => {
      const insertedId = new ObjectId();
      insertOne.mockResolvedValue({ acknowledged: true, insertedId });

      await expect(repo.create(input)).resolves.toEqual(
        expect.objectContaining({
          id: insertedId.toHexString(),
          userId,
          purpose: "password_recovery",
          selector: "sel",
          tokenHash: "hash",
          expiresAt,
          usedAt: null
        })
      );

      const [doc] = insertOne.mock.calls[0];
      expect(doc.user_id).toBeInstanceOf(ObjectId);
      expect(doc.user_id.toHexString()).toBe(userId);
      expect(doc.used_at).toBeNull();
    });

    it("rejects a user id that is not an ObjectId", async () => {
      await expect(repo.create({ ...input, userId: "not-an-object-id" })).rejects.toThrow(
        "is not a valid user id"
      );
      expect(insertOne).not.toHaveBeenCalled();
    });

    it("rejects an unacknowledged insert", async () => {
      insertOne.mockResolvedValue({ acknowledged: false, insertedId: new ObjectId() });

      await expect(repo.create(input)).rejects.toThrow("Failed to create action token");
    });
  });

  describe("findBySelector", () => {
    it("filters on selector and purpose together", async () => {
      findOne.mockResolvedValue(null);

      await expect(repo.findBySelector("sel", "password_recovery")).resolves.toBeNull();
      expect(findOne).toHaveBeenCalledWith({ selector: "sel", purpose: "password_recovery" });
    });

    it("maps a stored document", async () => {
      const _id = new ObjectId();
      const createdAt = new Date();
      findOne.mockResolvedValue({
        _id,
        user_id: new ObjectId(userId),
        purpose: "password_recovery",
        selector: "sel",
        token_hash: "hash",
        expires_at: expiresAt,
        used_at: null,
        created_at: createdAt,
        updated_at: createdAt
      });

      await expect(repo.findBySelector("sel", "password_recovery")).resolves.toEqual({
        id: _id.toHexString(),
        userId,
        purpose: "password_recovery",
        selector: "sel",
        tokenHash: "hash",
        expiresAt,
        usedAt: null,
        createdAt
      });
    });
  });

  describe("consume", () => {
    // The conditions live in the filter of one updateOne, so the server decides the race.
    it("conditions the write on purpose, unused and unexpired", async () => {
      updateOne.mockResolvedValue({ modifiedCount: 1 });

      await repo.consume("sel", "password_recovery");

      const [filter, update] = updateOne.mock.calls[0];
      expect(filter).toEqual({
        selector: "sel",
        purpose: "password_recovery",
        used_at: null,
        expires_at: { $gt: expect.any(Date) as Date }
      });
      expect(update.$set.used_at).toBeInstanceOf(Date);
    });

    it("reports true only when this call modified the document", async () => {
      updateOne.mockResolvedValueOnce({ modifiedCount: 1 }).mockResolvedValueOnce({
        modifiedCount: 0
      });

      await expect(repo.consume("sel", "password_recovery")).resolves.toBe(true);
      await expect(repo.consume("sel", "password_recovery")).resolves.toBe(false);
    });
  });

  describe("invalidateByUserId", () => {
    it("marks only this user's unused tokens of the given purpose", async () => {
      updateMany.mockResolvedValue({ acknowledged: true, modifiedCount: 0 });

      await expect(repo.invalidateByUserId(userId, "password_recovery")).resolves.toBe(true);

      const [filter] = updateMany.mock.calls[0];
      expect(filter).toEqual({
        user_id: new ObjectId(userId),
        purpose: "password_recovery",
        used_at: null
      });
    });

    it("reports false for an unacknowledged write", async () => {
      updateMany.mockResolvedValue({ acknowledged: false });

      await expect(repo.invalidateByUserId(userId, "password_recovery")).resolves.toBe(false);
    });

    it("reports false when the write fails", async () => {
      updateMany.mockRejectedValue(new Error("socket closed"));

      await expect(repo.invalidateByUserId(userId, "password_recovery")).resolves.toBe(false);
    });

    it("reports false for a malformed user id", async () => {
      await expect(repo.invalidateByUserId("not-an-object-id", "password_recovery")).resolves.toBe(
        false
      );
    });
  });

  describe("createSuperseding", () => {
    beforeEach(() => {
      userFindOneAndUpdate.mockResolvedValue({
        _id: new ObjectId(userId),
        action_token_seq: { password_recovery: 4 }
      });
      insertOne.mockResolvedValue({ acknowledged: true, insertedId: new ObjectId() });
      updateMany.mockResolvedValue({ acknowledged: true, modifiedCount: 1 });
    });

    it("takes the next issue number, inserts the token with it, then retires older tokens", async () => {
      const result = await repo.createSuperseding(input);

      expect(result).toEqual(expect.objectContaining({ selector: "sel", tokenHash: "hash" }));

      const [counterFilter, counterUpdate, counterOptions] = userFindOneAndUpdate.mock.calls[0];
      expect(counterFilter).toEqual({ _id: new ObjectId(userId) });
      expect(counterUpdate).toEqual({ $inc: { "action_token_seq.password_recovery": 1 } });
      expect(counterOptions).toEqual(expect.objectContaining({ returnDocument: "after" }));

      expect(insertOne.mock.calls[0][0].issue_seq).toBe(4);

      expect(userFindOneAndUpdate.mock.invocationCallOrder[0]).toBeLessThan(
        insertOne.mock.invocationCallOrder[0]
      );
      expect(insertOne.mock.invocationCallOrder[0]).toBeLessThan(
        updateMany.mock.invocationCallOrder[0]
      );
      // Only tokens numbered below the new one, so a concurrent, newer issuance survives.
      expect(updateMany.mock.calls[0][0]).toEqual({
        user_id: new ObjectId(userId),
        purpose: "password_recovery",
        used_at: null,
        $or: [{ issue_seq: { $lt: 4 } }, { issue_seq: { $exists: false } }]
      });
    });

    it("returns null when the account does not exist", async () => {
      userFindOneAndUpdate.mockResolvedValueOnce(null);

      await expect(repo.createSuperseding(input)).resolves.toBeNull();
      expect(insertOne).not.toHaveBeenCalled();
    });

    it("returns null when taking the issue number fails", async () => {
      userFindOneAndUpdate.mockRejectedValueOnce(new Error("socket closed"));

      await expect(repo.createSuperseding(input)).resolves.toBeNull();
      expect(insertOne).not.toHaveBeenCalled();
    });

    it("returns null when the insert fails", async () => {
      insertOne.mockResolvedValueOnce({ acknowledged: false, insertedId: new ObjectId() });

      await expect(repo.createSuperseding(input)).resolves.toBeNull();
    });

    it("still returns the token when retiring older ones fails", async () => {
      updateMany.mockRejectedValueOnce(new Error("socket closed"));

      await expect(repo.createSuperseding(input)).resolves.toEqual(
        expect.objectContaining({ selector: "sel" })
      );
    });

    it("returns null for a malformed user id", async () => {
      await expect(
        repo.createSuperseding({ ...input, userId: "not-an-object-id" })
      ).resolves.toBeNull();
      expect(userFindOneAndUpdate).not.toHaveBeenCalled();
    });
  });

  describe("commitRecovery", () => {
    const magicLinkUpdateMany = jest.fn<Promise<unknown>, [unknown, unknown]>();

    const recoveryRepo = new MongoActionTokenRepo(collection, userCollection, {
      updateMany: magicLinkUpdateMany
    } as unknown as Collection<IMongoMagicLinkDoc>);

    const commitInput = {
      selector: "sel",
      purpose: "password_recovery" as const,
      userId,
      passwordHash: "new-hash"
    };

    /** The token as stored before the consume, issued as the user's 3rd recovery token. */
    const storedToken = {
      _id: new ObjectId(),
      user_id: new ObjectId(userId),
      purpose: "password_recovery",
      selector: "sel",
      token_hash: "hash",
      expires_at: expiresAt,
      used_at: null,
      created_at: new Date(),
      updated_at: new Date(),
      issue_seq: 3
    };

    beforeEach(() => {
      findOneAndUpdate.mockResolvedValue(storedToken);
      updateOne.mockResolvedValue({ modifiedCount: 1 });
      updateMany.mockResolvedValue({ acknowledged: true, modifiedCount: 0 });
      userUpdateOne.mockResolvedValue({ matchedCount: 1, modifiedCount: 1 });
      userCountDocuments.mockResolvedValue(1);
      magicLinkUpdateMany.mockResolvedValue({ acknowledged: true, modifiedCount: 1 });
    });

    /** The `used_at` the consume wrote, which a restore must match exactly. */
    function consumedAt(): unknown {
      return findOneAndUpdate.mock.calls[0][1].$set.used_at;
    }

    it("consumes the token with one conditional write", async () => {
      await recoveryRepo.commitRecovery(commitInput);

      const [filter, update] = findOneAndUpdate.mock.calls[0];
      expect(filter).toEqual({
        selector: "sel",
        purpose: "password_recovery",
        used_at: null,
        expires_at: { $gt: expect.any(Date) as Date }
      });
      expect(update.$set.used_at).toBeInstanceOf(Date);
    });

    it("writes the password only while the token is still the latest issued", async () => {
      await recoveryRepo.commitRecovery(commitInput);

      expect(userUpdateOne.mock.calls[0][0]).toEqual({
        _id: new ObjectId(userId),
        "action_token_seq.password_recovery": 3
      });
    });

    it("advances the magic-link epoch in the same update that writes the password", async () => {
      await recoveryRepo.commitRecovery(commitInput);

      expect(userUpdateOne).toHaveBeenCalledTimes(1);
      expect(userUpdateOne.mock.calls[0][1]).toEqual({
        $set: { password: "new-hash", updated_at: expect.any(Date) as Date },
        $inc: { magic_link_epoch: 1 }
      });
    });

    it("revokes magic links before writing the password, then retires older tokens", async () => {
      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: true,
        magicLinksInvalidated: true
      });

      expect(magicLinkUpdateMany.mock.invocationCallOrder[0]).toBeLessThan(
        userUpdateOne.mock.invocationCallOrder[0]
      );
      expect(userUpdateOne.mock.invocationCallOrder[0]).toBeLessThan(
        updateMany.mock.invocationCallOrder[0]
      );
      // A token issued after this one (a higher number) is left alone.
      expect(updateMany.mock.calls[0][0]).toEqual({
        user_id: new ObjectId(userId),
        purpose: "password_recovery",
        used_at: null,
        $or: [{ issue_seq: { $lt: 3 } }, { issue_seq: { $exists: false } }]
      });
      // Nothing was put back.
      expect(updateOne).not.toHaveBeenCalled();
    });

    it("requires a user with no issue counter for a token stored without a number", async () => {
      findOneAndUpdate.mockResolvedValueOnce({ ...storedToken, issue_seq: undefined });

      await recoveryRepo.commitRecovery(commitInput);

      expect(userUpdateOne.mock.calls[0][0]).toEqual({
        _id: new ObjectId(userId),
        "action_token_seq.password_recovery": { $exists: false }
      });
    });

    it("reports no revoked links when no magic-link collection is configured", async () => {
      const withoutMagicLinks = new MongoActionTokenRepo(collection, userCollection);

      await expect(withoutMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: true,
        magicLinksInvalidated: false
      });
    });

    it("reports already_used without touching links or the password", async () => {
      findOneAndUpdate.mockResolvedValueOnce(null);

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "already_used"
      });
      expect(magicLinkUpdateMany).not.toHaveBeenCalled();
      expect(userUpdateOne).not.toHaveBeenCalled();
    });

    it("reports a failed consume as retryable without touching anything else", async () => {
      findOneAndUpdate.mockRejectedValueOnce(new Error("socket closed"));

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
      expect(magicLinkUpdateMany).not.toHaveBeenCalled();
      expect(userUpdateOne).not.toHaveBeenCalled();
    });

    it("refuses a token superseded after it was consumed, and keeps it spent", async () => {
      // The account exists, but its counter has moved past this token's number.
      userUpdateOne.mockResolvedValueOnce({ matchedCount: 0, modifiedCount: 0 });

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "already_used"
      });
      expect(userCountDocuments).toHaveBeenCalledWith({ _id: new ObjectId(userId) }, { limit: 1 });
      expect(updateOne).not.toHaveBeenCalled();
      expect(updateMany).not.toHaveBeenCalled();
    });

    it("puts the token back and leaves the password alone when revocation fails", async () => {
      magicLinkUpdateMany.mockRejectedValueOnce(new Error("socket closed"));

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "revocation_failed"
      });
      expect(userUpdateOne).not.toHaveBeenCalled();

      const [restoreFilter, restoreUpdate] = updateOne.mock.calls[0];
      expect(restoreFilter).toEqual({
        selector: "sel",
        purpose: "password_recovery",
        used_at: consumedAt()
      });
      expect(restoreUpdate.$set.used_at).toBeNull();
    });

    it("puts the token back when the account no longer exists", async () => {
      userUpdateOne.mockResolvedValueOnce({ matchedCount: 0, modifiedCount: 0 });
      userCountDocuments.mockResolvedValueOnce(0);

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
      expect(updateOne).toHaveBeenCalledTimes(1);
      expect(updateOne.mock.calls[0][1].$set.used_at).toBeNull();
      expect(updateMany).not.toHaveBeenCalled();
    });

    it("puts the token back when the password write throws", async () => {
      userUpdateOne.mockRejectedValueOnce(new Error("socket closed"));

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
      expect(updateOne.mock.calls[0][1].$set.used_at).toBeNull();
    });

    it("still reports the failure when putting the token back fails", async () => {
      userUpdateOne.mockRejectedValueOnce(new Error("socket closed"));
      updateOne.mockRejectedValueOnce(new Error("socket closed"));

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
    });

    it("spends nothing for a malformed user id", async () => {
      await expect(
        recoveryRepo.commitRecovery({ ...commitInput, userId: "not-an-object-id" })
      ).resolves.toEqual({ ok: false, reason: "password_update_failed" });
      expect(findOneAndUpdate).not.toHaveBeenCalled();
    });

    it("succeeds even when retiring older tokens fails", async () => {
      updateMany.mockRejectedValueOnce(new Error("socket closed"));

      await expect(recoveryRepo.commitRecovery(commitInput)).resolves.toEqual({
        ok: true,
        magicLinksInvalidated: true
      });
    });
  });

  describe("commitEmailVerification", () => {
    const accountFindOneAndUpdate = jest.fn<Promise<unknown>, [unknown, unknown, unknown]>();

    const verifyingRepo = new MongoActionTokenRepo(collection, userCollection, undefined, {
      findOneAndUpdate: accountFindOneAndUpdate
    } as unknown as Collection<IMongoAccountSecurityDoc>);

    const commitInput = { selector: "sel", purpose: "email_verification" as const, userId };

    const storedToken = {
      _id: new ObjectId(),
      user_id: new ObjectId(userId),
      purpose: "email_verification",
      selector: "sel",
      token_hash: "hash",
      expires_at: expiresAt,
      used_at: null,
      created_at: new Date(),
      updated_at: new Date(),
      issue_seq: 1
    };

    beforeEach(() => {
      findOneAndUpdate.mockResolvedValue(storedToken);
      accountFindOneAndUpdate.mockResolvedValue({
        user_id: new ObjectId(userId),
        status: "pending_email_verification",
        email_verified_at: null,
        updated_at: new Date()
      });
      updateMany.mockResolvedValue({ acknowledged: true, modifiedCount: 0 });
      updateOne.mockResolvedValue({ modifiedCount: 1 });
    });

    it("consumes the token bound to its user, then marks the account verified", async () => {
      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: true,
        previousStatus: "pending_email_verification",
        alreadyVerified: false
      });

      expect(findOneAndUpdate.mock.calls[0][0]).toEqual({
        selector: "sel",
        purpose: "email_verification",
        user_id: new ObjectId(userId),
        used_at: null,
        expires_at: { $gt: expect.any(Date) as Date }
      });

      const [filter, update] = accountFindOneAndUpdate.mock.calls[0];
      // Conditional on status in the same atomic write, so a disabled account is never
      // marked verified, even one disabled after the token was checked.
      expect(filter).toEqual({
        user_id: new ObjectId(userId),
        status: { $in: ["pending_email_verification", "active"] }
      });
      expect(update).toEqual([
        {
          $set: {
            status: "active",
            email_verified_at: { $ifNull: ["$email_verified_at", expect.any(Date)] },
            updated_at: expect.any(Date) as Date
          }
        }
      ]);
      expect(findOneAndUpdate.mock.invocationCallOrder[0]).toBeLessThan(
        accountFindOneAndUpdate.mock.invocationCallOrder[0]
      );
      // Siblings retired; nothing put back.
      expect(updateMany.mock.calls[0][0]).toEqual({
        user_id: new ObjectId(userId),
        purpose: "email_verification",
        used_at: null
      });
      expect(updateOne).not.toHaveBeenCalled();
    });

    it("reports an account that was already verified", async () => {
      accountFindOneAndUpdate.mockResolvedValueOnce({
        user_id: new ObjectId(userId),
        status: "active",
        email_verified_at: new Date(),
        updated_at: new Date()
      });

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: true,
        previousStatus: "active",
        alreadyVerified: true
      });
    });

    it("reports already_used without touching the account", async () => {
      findOneAndUpdate.mockResolvedValueOnce(null);

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "already_used"
      });
      expect(accountFindOneAndUpdate).not.toHaveBeenCalled();
    });

    it("puts the token back when the account may not be verified", async () => {
      accountFindOneAndUpdate.mockResolvedValueOnce(null);

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "not_permitted"
      });
      const consumedAt = (findOneAndUpdate.mock.calls[0][1] as { $set: { used_at: Date } }).$set
        .used_at;
      expect(updateOne).toHaveBeenCalledWith(
        { selector: "sel", purpose: "email_verification", used_at: consumedAt },
        { $set: { used_at: null, updated_at: expect.any(Date) as Date } }
      );
      expect(updateMany).not.toHaveBeenCalled();
    });

    it("puts the token back when the account write fails", async () => {
      accountFindOneAndUpdate.mockRejectedValueOnce(new Error("socket closed"));

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "update_failed"
      });
      expect(updateOne).toHaveBeenCalledTimes(1);
    });

    it("still succeeds when retiring sibling tokens fails", async () => {
      updateMany.mockRejectedValueOnce(new Error("socket closed"));

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toMatchObject({
        ok: true
      });
    });

    it("spends nothing when no account security collection was given", async () => {
      await expect(repo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "update_failed"
      });
      expect(findOneAndUpdate).not.toHaveBeenCalled();
    });

    it("spends nothing for a malformed user id", async () => {
      await expect(
        verifyingRepo.commitEmailVerification({ ...commitInput, userId: "nope" })
      ).resolves.toEqual({ ok: false, reason: "update_failed" });
      expect(findOneAndUpdate).not.toHaveBeenCalled();
    });
  });
});
