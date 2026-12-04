import { Collection, FindOptions, ObjectId } from "mongodb";
import { MongoMagicLinkRepo } from "./magicLink.repo";
import { IMongoMagicLinkDoc, IMongoUserDoc } from "../../infra/databases/mongo/types";

describe("MongoMagicLinkRepo", () => {
  const insertOne = jest.fn<Promise<unknown>, [IMongoMagicLinkDoc]>();
  const findOne = jest.fn<Promise<unknown>, [unknown]>();
  const updateOne = jest.fn<Promise<unknown>, [unknown, unknown]>();
  const findOneAndUpdate = jest.fn<Promise<unknown>, [unknown, unknown, unknown]>();

  const collection = {
    insertOne,
    findOne,
    updateOne,
    findOneAndUpdate
  } as unknown as Collection<IMongoMagicLinkDoc>;

  const userFindOne = jest.fn<Promise<unknown>, [unknown, FindOptions]>();
  const userCollection = { findOne: userFindOne } as unknown as Collection<IMongoUserDoc>;

  const repo = new MongoMagicLinkRepo(collection, userCollection);

  const userId = new ObjectId();
  const linkId = new ObjectId();

  function link(overrides: Partial<IMongoMagicLinkDoc> = {}): IMongoMagicLinkDoc {
    return {
      _id: linkId,
      user_id: userId,
      lookup_key: "lookup-key-12345",
      token_hash: "hash",
      expires_at: new Date(Date.now() + 60_000),
      used_at: null,
      created_at: new Date(),
      updated_at: new Date(),
      issued_epoch: 2,
      ...overrides
    };
  }

  function userEpoch(primaryEpoch: number | undefined, secondaryEpoch = primaryEpoch): void {
    userFindOne.mockImplementation((_filter, options) => {
      const epoch = options.readPreference === "primary" ? primaryEpoch : secondaryEpoch;
      return Promise.resolve(epoch === undefined ? { _id: userId } : { magic_link_epoch: epoch });
    });
  }

  beforeEach(() => {
    jest.clearAllMocks();
    updateOne.mockResolvedValue({ modifiedCount: 1 });
  });

  describe("create", () => {
    it("records the primary's epoch on the link when a secondary is behind", async () => {
      userEpoch(4, 3);
      insertOne.mockResolvedValue({ insertedId: new ObjectId() });

      await repo.create({
        userId: userId.toHexString(),
        lookupKey: "k",
        tokenHash: "h",
        expiresAt: new Date(Date.now() + 60_000)
      });

      expect(userFindOne).toHaveBeenCalledWith(
        { _id: userId },
        { projection: { magic_link_epoch: 1 }, readPreference: "primary" }
      );
      expect(insertOne.mock.calls[0][0].issued_epoch).toBe(4);
    });

    it("records epoch 0 for a user that has never recovered a password", async () => {
      userEpoch(undefined);
      insertOne.mockResolvedValue({ insertedId: new ObjectId() });

      await repo.create({
        userId: userId.toHexString(),
        lookupKey: "k",
        tokenHash: "h",
        expiresAt: new Date(Date.now() + 60_000)
      });

      expect(insertOne.mock.calls[0][0].issued_epoch).toBe(0);
    });

    it("stores no epoch when built without the users collection", async () => {
      const withoutUsers = new MongoMagicLinkRepo(collection);
      insertOne.mockResolvedValue({ insertedId: new ObjectId() });

      await withoutUsers.create({
        userId: userId.toHexString(),
        lookupKey: "k",
        tokenHash: "h",
        expiresAt: new Date(Date.now() + 60_000)
      });

      expect(insertOne.mock.calls[0][0]).not.toHaveProperty("issued_epoch");
      expect(userFindOne).not.toHaveBeenCalled();
    });
  });

  describe("findByLookupKey", () => {
    it("returns a link issued under the current epoch as live", async () => {
      findOne.mockResolvedValue(link({ issued_epoch: 2 }));
      userEpoch(2);

      await expect(repo.findByLookupKey("lookup-key-12345")).resolves.toMatchObject({
        usedAt: null
      });
      expect(updateOne).not.toHaveBeenCalled();
    });

    it("reports a superseded link as used even when a secondary is behind", async () => {
      findOne.mockResolvedValue(link({ issued_epoch: 2 }));
      userEpoch(3, 2);

      const found = await repo.findByLookupKey("lookup-key-12345");

      expect(found?.usedAt).toBeInstanceOf(Date);
      expect(updateOne).toHaveBeenCalledWith(
        { _id: linkId, used_at: null },
        { $set: { used_at: expect.any(Date) as Date, updated_at: expect.any(Date) as Date } }
      );
    });

    it("treats a link stored without an epoch as epoch 0", async () => {
      findOne.mockResolvedValue(link({ issued_epoch: undefined }));
      userEpoch(1);

      const found = await repo.findByLookupKey("lookup-key-12345");

      expect(found?.usedAt).toBeInstanceOf(Date);
    });

    it("still reports a superseded link as used when marking it fails", async () => {
      findOne.mockResolvedValue(link({ issued_epoch: 0 }));
      userEpoch(1);
      updateOne.mockRejectedValueOnce(new Error("socket closed"));

      const found = await repo.findByLookupKey("lookup-key-12345");

      expect(found?.usedAt).toBeInstanceOf(Date);
    });
  });

  describe("consume", () => {
    it("spends a link issued under the current epoch", async () => {
      findOneAndUpdate.mockResolvedValue(link({ issued_epoch: 2 }));
      userEpoch(2);

      await expect(repo.consume("lookup-key-12345")).resolves.toBe(true);
      expect(findOneAndUpdate.mock.calls[0][0]).toEqual({
        lookup_key: "lookup-key-12345",
        used_at: null
      });
    });

    // A recovery that lands between the service's lookup and its consume still wins.
    it("refuses a link superseded after it was looked up, leaving it spent", async () => {
      findOneAndUpdate.mockResolvedValue(link({ issued_epoch: 2 }));
      userEpoch(3, 2);

      await expect(repo.consume("lookup-key-12345")).resolves.toBe(false);
      expect(userFindOne.mock.invocationCallOrder[0]).toBeGreaterThan(
        findOneAndUpdate.mock.invocationCallOrder[0]
      );
    });

    it("refuses a link that is already spent", async () => {
      findOneAndUpdate.mockResolvedValue(null);

      await expect(repo.consume("lookup-key-12345")).resolves.toBe(false);
      expect(userFindOne).not.toHaveBeenCalled();
    });
  });
});
