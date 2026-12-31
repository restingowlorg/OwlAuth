import { randomUUID } from "crypto";
import { Collection, MongoClient, ObjectId } from "mongodb";
import { connectMongo } from "./db";
import { MongoAdapter } from "./adapter";
import {
  IMongoAccountSecurityDoc,
  IMongoActionTokenDoc,
  IMongoMagicLinkDoc,
  IMongoUserDoc
} from "./types";
import { MongoUserRepo } from "../../../repositories/mongo/user.repo";
import { MongoAccountSecurityRepo } from "../../../repositories/mongo/accountSecurity.repo";
import { MongoActionTokenRepo } from "../../../repositories/mongo/actionToken.repo";
import { MongoMagicLinkRepo } from "../../../repositories/mongo/magicLink.repo";
import { ActionTokenPurpose, DuplicateUserError } from "../../../repositories/contracts";
import { createAuthManager } from "../../../core/auth.manager";
import { EmailVerificationDelivery, RecoveryDelivery } from "../../../core/types";
import { BcryptAdapter } from "../../security/bcrypt.adapter";

const configuredMongoUri = process.env.MONGODB_TEST_URI;
const mongoUri = configuredMongoUri ?? "mongodb://127.0.0.1:27017/owlauth_test";
const runIntegrationTests = process.env.RUN_DATABASE_INTEGRATION_TESTS === "true";
const integrationDescribe = runIntegrationTests ? describe : describe.skip;
const userCollectionName = "users";
const accountSecurityCollectionName = "account_security";

if (runIntegrationTests && !configuredMongoUri) {
  throw new Error("MONGODB_TEST_URI is required when RUN_DATABASE_INTEGRATION_TESTS is true");
}

integrationDescribe("MongoDB adapter integration", () => {
  const client = new MongoClient(mongoUri);
  const database = client.db();

  async function createUserCollection(options?: {
    usernameUnique?: boolean;
    emailPartial?: boolean;
  }): Promise<Collection<IMongoUserDoc>> {
    await database.dropDatabase();
    const collection = await database.createCollection<IMongoUserDoc>(userCollectionName);
    await collection.createIndex(
      { email: 1 },
      options?.emailPartial
        ? { unique: true, partialFilterExpression: { email: { $exists: true } } }
        : { unique: true }
    );

    if (options?.usernameUnique ?? true) {
      await collection.createIndex({ username: 1 }, { unique: true });
    }

    return collection;
  }

  beforeAll(async () => {
    await client.connect();
  });

  beforeEach(async () => {
    await createUserCollection();
  });

  afterAll(async () => {
    await database.dropDatabase();
    await client.close();
  });

  it("connects when required unique indexes exist", async () => {
    const db = await connectMongo({
      mongoUri,
      userCollectionName,
      authTypes: ["credentials"]
    });

    await expect(db.userRepo.findByEmail("missing@example.com")).resolves.toBeNull();
    await db.close();
  });

  it("rejects a collection that is missing the username unique index", async () => {
    await createUserCollection({ usernameUnique: false });

    await expect(
      connectMongo({
        mongoUri,
        userCollectionName,
        authTypes: ["credentials"]
      })
    ).rejects.toThrow(
      "must have a non-partial, non-sparse, single-field unique index on 'username'"
    );
  });

  it("rejects a partial identity index", async () => {
    await createUserCollection({ emailPartial: true });

    await expect(
      connectMongo({
        mongoUri,
        userCollectionName,
        authTypes: ["credentials"]
      })
    ).rejects.toThrow("must have a non-partial, non-sparse, single-field unique index on 'email'");
  });

  it("maps a concurrent unique-key race to DuplicateUserError", async () => {
    const collection = database.collection<IMongoUserDoc>(userCollectionName);
    const users = new MongoUserRepo(collection);
    const input = {
      email: "duplicate@example.com",
      username: "duplicate_user",
      passwordHash: "hash"
    };

    const results = await Promise.allSettled([users.create(input), users.create(input)]);
    const fulfilled = results.filter((result) => result.status === "fulfilled");
    const rejected = results.filter(
      (result): result is PromiseRejectedResult => result.status === "rejected"
    );

    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0].reason).toBeInstanceOf(DuplicateUserError);
  });

  describe("account identity state", () => {
    const accountSecurityValidator = {
      $jsonSchema: {
        bsonType: "object",
        required: ["user_id", "status", "email_verified_at", "updated_at"],
        properties: {
          user_id: { bsonType: "objectId" },
          status: { enum: ["active", "pending_email_verification", "disabled"] },
          email_verified_at: { bsonType: ["date", "null"] },
          updated_at: { bsonType: "date" }
        }
      }
    };

    async function createAccountSecurityCollection(options?: {
      userIdUnique?: boolean;
      validator?: Record<string, unknown> | null;
      validationAction?: "error" | "warn";
      validationLevel?: "strict" | "moderate" | "off";
    }): Promise<Collection<IMongoAccountSecurityDoc>> {
      const validator =
        options?.validator === undefined ? accountSecurityValidator : options.validator;

      const collection = await database.createCollection<IMongoAccountSecurityDoc>(
        accountSecurityCollectionName,
        validator === null
          ? undefined
          : {
              validator,
              ...(options?.validationAction ? { validationAction: options.validationAction } : {}),
              ...(options?.validationLevel ? { validationLevel: options.validationLevel } : {})
            }
      );

      if (options?.userIdUnique ?? true) {
        await collection.createIndex({ user_id: 1 }, { unique: true });
      }

      return collection;
    }

    const connectOptions = {
      mongoUri,
      userCollectionName,
      accountSecurityCollectionName,
      authTypes: ["credentials" as const]
    };

    it("connects when the account security collection is valid", async () => {
      await createAccountSecurityCollection();

      const db = await connectMongo({ ...connectOptions, accountSecurity: true });

      expect(db.accountSecurityRepo).toBeDefined();
      await db.close();
    });

    it("does not build the repository when the feature is disabled", async () => {
      const db = await connectMongo({ ...connectOptions, accountSecurity: false });

      expect(db.accountSecurityRepo).toBeUndefined();
      await db.close();
    });

    it("rejects a collection that is missing the user_id unique index", async () => {
      await createAccountSecurityCollection({ userIdUnique: false });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must have a non-partial, non-sparse, single-field unique index on 'user_id'"
      );
    });

    it("rejects a collection with no validator at all", async () => {
      await createAccountSecurityCollection({ validator: null });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must have a $jsonSchema validator"
      );
    });

    it("rejects a collection that does not exist", async () => {
      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "does not exist"
      );
    });

    it("rejects a validator that omits a required field", async () => {
      await createAccountSecurityCollection({
        validator: {
          $jsonSchema: {
            ...accountSecurityValidator.$jsonSchema,
            required: ["user_id", "status"]
          }
        }
      });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        /must list 'email_verified_at', 'updated_at' as required/
      );
    });

    it("rejects a validator with no status enum", async () => {
      await createAccountSecurityCollection({
        validator: {
          $jsonSchema: {
            ...accountSecurityValidator.$jsonSchema,
            properties: {
              ...accountSecurityValidator.$jsonSchema.properties,
              status: { bsonType: "string" }
            }
          }
        }
      });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly the known statuses"
      );
    });

    // An enum permitting an extra value reintroduces exactly the problem the validator
    // exists to prevent, so a superset is rejected rather than tolerated.
    it("rejects a status enum that permits an extra value", async () => {
      await createAccountSecurityCollection({
        validator: {
          $jsonSchema: {
            ...accountSecurityValidator.$jsonSchema,
            properties: {
              ...accountSecurityValidator.$jsonSchema.properties,
              status: {
                enum: ["active", "pending_email_verification", "disabled", "suspended"]
              }
            }
          }
        }
      });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly the known statuses"
      );
    });

    // A declared validator is not an enforced one: validationAction "warn" logs the
    // violation and stores the document anyway.
    it("rejects a validator that only warns instead of rejecting", async () => {
      await createAccountSecurityCollection({ validationAction: "warn" });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "validationAction 'warn'"
      );
    });

    it("rejects a validator that is switched off", async () => {
      await createAccountSecurityCollection({ validationLevel: "off" });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "validationLevel 'off'"
      );
    });

    it("accepts explicit strict/error settings", async () => {
      await createAccountSecurityCollection({
        validationAction: "error",
        validationLevel: "strict"
      });

      const db = await connectMongo({ ...connectOptions, accountSecurity: true });

      expect(db.accountSecurityRepo).toBeDefined();
      await db.close();
    });

    it("confirms a warn-only validator really would store a mistyped status", async () => {
      // Demonstrates what the enforcement check protects against.
      const collection = await createAccountSecurityCollection({ validationAction: "warn" });

      await expect(
        collection.insertOne({
          user_id: new ObjectId(),
          status: "disable",
          email_verified_at: null,
          updated_at: new Date()
        } as unknown as IMongoAccountSecurityDoc)
      ).resolves.toBeDefined();
    });

    it("rejects a validator declaring user_id as a string", async () => {
      await createAccountSecurityCollection({
        validator: {
          $jsonSchema: {
            ...accountSecurityValidator.$jsonSchema,
            properties: {
              ...accountSecurityValidator.$jsonSchema.properties,
              user_id: { bsonType: "string" }
            }
          }
        }
      });

      await expect(connectMongo({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must declare 'user_id' as bsonType 'objectId'"
      );
    });

    it("lets the validator reject a mistyped status at write time", async () => {
      const collection = await createAccountSecurityCollection();

      await expect(
        collection.insertOne({
          user_id: new ObjectId(),
          status: "disable",
          email_verified_at: null,
          updated_at: new Date()
        } as unknown as IMongoAccountSecurityDoc)
      ).rejects.toThrow();
    });

    it("rejects an enabled feature with no collection name", async () => {
      await createAccountSecurityCollection();

      await expect(
        connectMongo({
          mongoUri,
          userCollectionName,
          authTypes: ["credentials"],
          accountSecurity: true
        })
      ).rejects.toThrow("'accountSecurityCollectionName' is not provided");
    });

    it("round-trips an account security record", async () => {
      const collection = await createAccountSecurityCollection();

      const users = new MongoUserRepo(database.collection<IMongoUserDoc>(userCollectionName));
      const user = await users.create({
        email: "state@example.com",
        username: "state_user",
        passwordHash: "hash"
      });

      const accountSecurity = new MongoAccountSecurityRepo(collection);

      const created = await accountSecurity.create({
        userId: user.id,
        status: "active",
        emailVerifiedAt: null
      });
      expect(created.status).toBe("active");
      expect(created.userId).toBe(user.id);

      const found = await accountSecurity.findByUserId(user.id);
      expect(found?.status).toBe("active");
      expect(found?.userId).toBe(user.id);
      expect(found?.emailVerifiedAt).toBeNull();
      expect(found?.updatedAt).toBeInstanceOf(Date);
    });

    it("returns null for a malformed user id", async () => {
      const collection = await createAccountSecurityCollection();
      const accountSecurity = new MongoAccountSecurityRepo(collection);

      await expect(accountSecurity.findByUserId("not-an-object-id")).resolves.toBeNull();
    });
  });

  describe("password recovery", () => {
    const actionTokenCollectionName = "action_tokens";
    const purpose: ActionTokenPurpose = "password_recovery";

    async function createActionTokenCollection(options?: {
      selectorUnique?: boolean;
    }): Promise<Collection<IMongoActionTokenDoc>> {
      const collection =
        await database.createCollection<IMongoActionTokenDoc>(actionTokenCollectionName);

      if (options?.selectorUnique ?? true) {
        await collection.createIndex({ selector: 1 }, { unique: true });
      }

      return collection;
    }

    const connectOptions = {
      mongoUri,
      userCollectionName,
      actionTokenCollectionName
    };

    async function createUser(label: string): Promise<string> {
      const users = new MongoUserRepo(database.collection<IMongoUserDoc>(userCollectionName));
      const user = await users.create({
        email: `${label}@example.com`,
        username: label,
        passwordHash: "hash"
      });
      return user.id;
    }

    it("connects when the action token collection is valid", async () => {
      await createActionTokenCollection();

      const db = await connectMongo({
        ...connectOptions,
        authTypes: ["credentials", "recovery"]
      });

      expect(db.actionTokenRepo).toBeDefined();
      await db.close();
    });

    it("does not build the repository when recovery is not enabled", async () => {
      const db = await connectMongo({ ...connectOptions, authTypes: ["credentials"] });

      expect(db.actionTokenRepo).toBeUndefined();
      await db.close();
    });

    it("rejects recovery with no collection name", async () => {
      await expect(
        connectMongo({ mongoUri, userCollectionName, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow("'actionTokenCollectionName' is not provided");
    });

    it("rejects a collection without a unique selector index", async () => {
      await createActionTokenCollection({ selectorUnique: false });

      await expect(
        connectMongo({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow(
        "must have a non-partial, non-sparse, single-field unique index on 'selector'"
      );
    });

    // The acceptance criterion the whole design rests on, against a real server: of many
    // simultaneous attempts to spend one token, exactly one is told it succeeded.
    it("lets exactly one of many concurrent consumers spend a token", async () => {
      const tokens = new MongoActionTokenRepo(
        await createActionTokenCollection(),
        database.collection<IMongoUserDoc>(userCollectionName)
      );
      const userId = await createUser("race_user");

      await tokens.create({
        userId,
        purpose,
        selector: "race-selector",
        tokenHash: "hash",
        expiresAt: new Date(Date.now() + 15 * 60 * 1000)
      });

      const results = await Promise.all(
        Array.from({ length: 10 }, () => tokens.consume("race-selector", purpose))
      );

      expect(results.filter(Boolean)).toHaveLength(1);
      const stored = await tokens.findBySelector("race-selector", purpose);
      expect(stored?.usedAt).toBeInstanceOf(Date);
    });

    it("refuses to spend an expired token", async () => {
      const tokens = new MongoActionTokenRepo(
        await createActionTokenCollection(),
        database.collection<IMongoUserDoc>(userCollectionName)
      );
      const userId = await createUser("expired_user");

      await tokens.create({
        userId,
        purpose,
        selector: "expired-selector",
        tokenHash: "hash",
        expiresAt: new Date(Date.now() - 1000)
      });

      await expect(tokens.consume("expired-selector", purpose)).resolves.toBe(false);
    });

    it("rejects a second token with the same selector", async () => {
      const tokens = new MongoActionTokenRepo(
        await createActionTokenCollection(),
        database.collection<IMongoUserDoc>(userCollectionName)
      );
      const userId = await createUser("dup_selector_user");
      const input = {
        userId,
        purpose,
        selector: "dup-selector",
        tokenHash: "hash",
        expiresAt: new Date(Date.now() + 60_000)
      };

      await tokens.create(input);
      await expect(tokens.create(input)).rejects.toThrow();
    });

    it("invalidates only the user's outstanding tokens", async () => {
      const tokens = new MongoActionTokenRepo(
        await createActionTokenCollection(),
        database.collection<IMongoUserDoc>(userCollectionName)
      );
      const userId = await createUser("invalidate_user");
      const otherId = await createUser("other_user");
      const expiresAt = new Date(Date.now() + 60_000);

      await tokens.create({ userId, purpose, selector: "mine-1", tokenHash: "h", expiresAt });
      await tokens.create({ userId, purpose, selector: "mine-2", tokenHash: "h", expiresAt });
      await tokens.create({
        userId: otherId,
        purpose,
        selector: "theirs",
        tokenHash: "h",
        expiresAt
      });

      await expect(tokens.invalidateByUserId(userId, purpose)).resolves.toBe(true);

      await expect(tokens.consume("mine-1", purpose)).resolves.toBe(false);
      await expect(tokens.consume("mine-2", purpose)).resolves.toBe(false);
      await expect(tokens.consume("theirs", purpose)).resolves.toBe(true);
    });

    it("createSuperseding leaves exactly one live token for the user", async () => {
      const tokens = new MongoActionTokenRepo(
        await createActionTokenCollection(),
        database.collection<IMongoUserDoc>(userCollectionName)
      );
      const userId = await createUser("supersede_user");
      const expiresAt = new Date(Date.now() + 60_000);

      await tokens.create({ userId, purpose, selector: "old-sel", tokenHash: "h", expiresAt });

      const newToken = await tokens.createSuperseding({
        userId,
        purpose,
        selector: "new-sel",
        tokenHash: "h2",
        expiresAt
      });

      expect(newToken).not.toBeNull();
      await expect(tokens.consume("old-sel", purpose)).resolves.toBe(false);
      await expect(tokens.consume("new-sel", purpose)).resolves.toBe(true);
    });

    describe("coordination across repository instances", () => {
      // Each repository instance stands in for a separate manager or process sharing the
      // database. Nothing in memory is shared between them.
      const expiresAt = () => new Date(Date.now() + 60_000);
      const usersCollection = () => database.collection<IMongoUserDoc>(userCollectionName);

      async function storedPassword(userId: string): Promise<string | undefined> {
        const doc = await usersCollection().findOne({ _id: new ObjectId(userId) });
        return doc?.password;
      }

      /**
       * Wraps a collection so one method waits for `release()` after signalling `reached`.
       * Lets a test hold one step of a confirmation open while another instance acts.
       */
      function pauseOn<T extends object>(
        target: T,
        method: keyof T & string
      ): { wrapped: T; reached: Promise<void>; release: () => void; arm: () => void } {
        let armed = false;
        let signalReached!: () => void;
        const reached = new Promise<void>((resolve) => {
          signalReached = resolve;
        });
        let release!: () => void;
        const gate = new Promise<void>((resolve) => {
          release = resolve;
        });

        const wrapped = new Proxy(target, {
          get(obj, prop) {
            const value: unknown = Reflect.get(obj, prop, obj);
            if (typeof value !== "function") return value;
            const bound = (value as (...args: unknown[]) => unknown).bind(obj);
            if (prop !== method) return bound;
            return async (...args: unknown[]) => {
              if (armed) {
                signalReached();
                await gate;
              }
              return bound(...args);
            };
          }
        });

        return { wrapped, reached, release, arm: () => (armed = true) };
      }

      it("only one of two concurrent issuances can change the password", async () => {
        const collection = await createActionTokenCollection();
        const managerA = new MongoActionTokenRepo(collection, usersCollection());
        const managerB = new MongoActionTokenRepo(collection, usersCollection());
        const userId = await createUser("concurrent_issue_user");

        const [a, b] = await Promise.all([
          managerA.createSuperseding({
            userId,
            purpose,
            selector: "sel-a",
            tokenHash: "ha",
            expiresAt: expiresAt()
          }),
          managerB.createSuperseding({
            userId,
            purpose,
            selector: "sel-b",
            tokenHash: "hb",
            expiresAt: expiresAt()
          })
        ]);
        expect(a).not.toBeNull();
        expect(b).not.toBeNull();

        const outcomes = [
          await managerA.commitRecovery({
            selector: "sel-a",
            purpose,
            userId,
            passwordHash: "hash-a"
          }),
          await managerB.commitRecovery({
            selector: "sel-b",
            purpose,
            userId,
            passwordHash: "hash-b"
          })
        ];

        expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
        const winner = outcomes[0].ok ? "hash-a" : "hash-b";
        await expect(storedPassword(userId)).resolves.toBe(winner);
      });

      // The race from review: confirmation A spends its token, a new token is issued and
      // redeemed through another manager, then A's delayed password write lands.
      it("refuses a delayed password write once a newer token has been issued", async () => {
        const collection = await createActionTokenCollection();
        const slowUsers = pauseOn(usersCollection(), "updateOne");
        const managerA = new MongoActionTokenRepo(collection, slowUsers.wrapped);
        const managerB = new MongoActionTokenRepo(collection, usersCollection());
        const userId = await createUser("delayed_write_user");

        await managerA.createSuperseding({
          userId,
          purpose,
          selector: "sel-a",
          tokenHash: "ha",
          expiresAt: expiresAt()
        });

        slowUsers.arm();
        const pendingA = managerA.commitRecovery({
          selector: "sel-a",
          purpose,
          userId,
          passwordHash: "hash-a"
        });
        await slowUsers.reached;

        await managerB.createSuperseding({
          userId,
          purpose,
          selector: "sel-b",
          tokenHash: "hb",
          expiresAt: expiresAt()
        });
        await expect(
          managerB.commitRecovery({ selector: "sel-b", purpose, userId, passwordHash: "hash-b" })
        ).resolves.toEqual({ ok: true, magicLinksInvalidated: false });

        slowUsers.release();
        await expect(pendingA).resolves.toEqual({ ok: false, reason: "already_used" });
        await expect(storedPassword(userId)).resolves.toBe("hash-b");
      });

      it("does not retire a token issued while an earlier confirmation is finishing", async () => {
        const slowTokens = pauseOn(await createActionTokenCollection(), "updateMany");
        const managerA = new MongoActionTokenRepo(slowTokens.wrapped, usersCollection());
        const managerB = new MongoActionTokenRepo(
          database.collection<IMongoActionTokenDoc>(actionTokenCollectionName),
          usersCollection()
        );
        const userId = await createUser("late_retire_user");

        await managerA.createSuperseding({
          userId,
          purpose,
          selector: "sel-a",
          tokenHash: "ha",
          expiresAt: expiresAt()
        });

        // Hold A at its last step, retiring older tokens, after its password write.
        slowTokens.arm();
        const pendingA = managerA.commitRecovery({
          selector: "sel-a",
          purpose,
          userId,
          passwordHash: "hash-a"
        });
        await slowTokens.reached;

        await managerB.createSuperseding({
          userId,
          purpose,
          selector: "sel-b",
          tokenHash: "hb",
          expiresAt: expiresAt()
        });

        slowTokens.release();
        await expect(pendingA).resolves.toEqual({ ok: true, magicLinksInvalidated: false });

        await expect(
          managerB.commitRecovery({ selector: "sel-b", purpose, userId, passwordHash: "hash-b" })
        ).resolves.toEqual({ ok: true, magicLinksInvalidated: false });
        await expect(storedPassword(userId)).resolves.toBe("hash-b");
      });

      it("revokes links in a shared magic-link collection, and leaves everything on failure", async () => {
        const collection = await createActionTokenCollection();
        const magicLinks = database.collection<IMongoMagicLinkDoc>("magic_links");
        const userId = await createUser("shared_links_user");
        const now = new Date();
        await magicLinks.insertOne({
          user_id: new ObjectId(userId),
          lookup_key: "existing-link",
          token_hash: "h",
          expires_at: expiresAt(),
          used_at: null,
          created_at: now,
          updated_at: now
        });

        const failingLinks = new Proxy(magicLinks, {
          get(obj, prop) {
            if (prop === "updateMany") return () => Promise.reject(new Error("socket closed"));
            const value: unknown = Reflect.get(obj, prop, obj);
            return typeof value === "function"
              ? (value as (...args: unknown[]) => unknown).bind(obj)
              : value;
          }
        });
        const failing = new MongoActionTokenRepo(collection, usersCollection(), failingLinks);
        const working = new MongoActionTokenRepo(collection, usersCollection(), magicLinks);

        await working.createSuperseding({
          userId,
          purpose,
          selector: "sel",
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        const commit = { selector: "sel", purpose, userId, passwordHash: "new-hash" };

        await expect(failing.commitRecovery(commit)).resolves.toEqual({
          ok: false,
          reason: "revocation_failed"
        });
        await expect(storedPassword(userId)).resolves.toBe("hash");
        expect((await magicLinks.findOne({ lookup_key: "existing-link" }))?.used_at).toBeNull();

        // The token was put back, so the user can retry.
        await expect(working.commitRecovery(commit)).resolves.toEqual({
          ok: true,
          magicLinksInvalidated: true
        });
        await expect(storedPassword(userId)).resolves.toBe("new-hash");
        expect((await magicLinks.findOne({ lookup_key: "existing-link" }))?.used_at).toBeInstanceOf(
          Date
        );
      });

      // The race from review: a login manager issues a link after recovery's revocation sweep
      // but before its password write.
      it("refuses a magic link issued while the password write is pending", async () => {
        const collection = await createActionTokenCollection();
        const magicLinks = database.collection<IMongoMagicLinkDoc>("magic_links");
        const slowUsers = pauseOn(usersCollection(), "updateOne");
        const recovery = new MongoActionTokenRepo(collection, slowUsers.wrapped, magicLinks);
        const loginLinks = new MongoMagicLinkRepo(magicLinks, usersCollection());
        const userId = await createUser("link_during_recovery_user");

        await recovery.createSuperseding({
          userId,
          purpose,
          selector: "sel",
          tokenHash: "h",
          expiresAt: expiresAt()
        });

        slowUsers.arm();
        const pending = recovery.commitRecovery({
          selector: "sel",
          purpose,
          userId,
          passwordHash: "new-hash"
        });
        await slowUsers.reached;

        await loginLinks.create({
          userId,
          lookupKey: "issued-mid-recovery",
          tokenHash: "h",
          expiresAt: expiresAt()
        });

        slowUsers.release();
        await expect(pending).resolves.toEqual({ ok: true, magicLinksInvalidated: true });

        // The sweep ran before the link existed, so only the epoch stops it.
        expect(
          (await magicLinks.findOne({ lookup_key: "issued-mid-recovery" }))?.used_at
        ).toBeNull();
        expect((await loginLinks.findByLookupKey("issued-mid-recovery"))?.usedAt).toBeInstanceOf(
          Date
        );
        await expect(loginLinks.consume("issued-mid-recovery")).resolves.toBe(false);

        // A link issued after the password changed works.
        await loginLinks.create({
          userId,
          lookupKey: "issued-after-recovery",
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        expect((await loginLinks.findByLookupKey("issued-after-recovery"))?.usedAt).toBeNull();
        await expect(loginLinks.consume("issued-after-recovery")).resolves.toBe(true);
      });

      // The insert itself can be delayed past the whole recovery; the epoch it read still
      // marks it as issued before the password changed.
      it("refuses a magic link whose insert lands after recovery completes", async () => {
        const collection = await createActionTokenCollection();
        const magicLinks = database.collection<IMongoMagicLinkDoc>("magic_links");
        const slowLinks = pauseOn(magicLinks, "insertOne");
        const recovery = new MongoActionTokenRepo(collection, usersCollection(), magicLinks);
        const loginLinks = new MongoMagicLinkRepo(slowLinks.wrapped, usersCollection());
        const userId = await createUser("delayed_link_insert_user");

        await recovery.createSuperseding({
          userId,
          purpose,
          selector: "sel",
          tokenHash: "h",
          expiresAt: expiresAt()
        });

        slowLinks.arm();
        const pendingLink = loginLinks.create({
          userId,
          lookupKey: "delayed-insert",
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        await slowLinks.reached;

        await expect(
          recovery.commitRecovery({ selector: "sel", purpose, userId, passwordHash: "new-hash" })
        ).resolves.toEqual({ ok: true, magicLinksInvalidated: true });

        slowLinks.release();
        await pendingLink;

        expect((await loginLinks.findByLookupKey("delayed-insert"))?.usedAt).toBeInstanceOf(Date);
        await expect(loginLinks.consume("delayed-insert")).resolves.toBe(false);
      });
    });

    // End to end through the public API: request, deliver, confirm, then log in with the
    // new password. The second confirm with the same token must fail.
    it("recovers an account through the public API", async () => {
      const collection = await createActionTokenCollection();

      const crypto = new BcryptAdapter();
      const users = new MongoUserRepo(database.collection<IMongoUserDoc>(userCollectionName));
      await users.create({
        email: "pwreset@example.com",
        username: "pwreset",
        passwordHash: await crypto.hashPassword("OriginalPassword!2026-unused")
      });

      const deliveries: RecoveryDelivery[] = [];
      let delivered!: () => void;
      const firstDelivery = new Promise<void>((resolve) => {
        delivered = resolve;
      });
      const auth = await createAuthManager({
        adapter: new MongoAdapter(connectOptions),
        authTypes: ["credentials", "recovery"],
        recovery: {
          deliver: (delivery) => {
            deliveries.push(delivery);
            delivered();
          }
        }
      });

      try {
        const requested = await auth.recovery.request("pwreset@example.com");
        expect(requested.httpCode).toBe(202);
        // Issuance and delivery run in the background after request() returns.
        await firstDelivery;
        expect(deliveries).toHaveLength(1);

        const unknown = await auth.recovery.request("nobody@example.com");
        expect(unknown).toEqual(requested);
        expect(deliveries).toHaveLength(1);

        // Password must not contain the email local part ("pwreset") or username ("pwreset");
        // 'w' is not a hex digit so neither can appear in the UUID portion.
        const newPassword = `Rk9!-${randomUUID()}`;
        const [first, second] = await Promise.all([
          auth.recovery.confirm(deliveries[0].token, newPassword),
          auth.recovery.confirm(deliveries[0].token, newPassword)
        ]);

        expect([first.success, second.success].filter(Boolean)).toHaveLength(1);

        const login = await auth.credentials.login("pwreset@example.com", newPassword);
        expect(login.success).toBe(true);

        const replay = await auth.recovery.confirm(deliveries[0].token, `Again-${randomUUID()}`);
        expect(replay.success).toBe(false);
        expect(replay.httpCode).toBe(400);

        // Only the hash of the secret half is ever written.
        const verifier = deliveries[0].token.split(".")[1];
        const stored = await collection.find({}).toArray();
        expect(stored.every((doc) => !doc.token_hash.includes(verifier))).toBe(true);
      } finally {
        await auth.disconnectDB();
      }
    });

    it("lets only the newest token work across two managers sharing the database", async () => {
      await createActionTokenCollection();

      const crypto = new BcryptAdapter();
      const users = new MongoUserRepo(database.collection<IMongoUserDoc>(userCollectionName));
      await users.create({
        email: "twomanagers@example.com",
        username: "twomanagers",
        passwordHash: await crypto.hashPassword("OriginalPassword!2026-unused")
      });

      const deliveries: RecoveryDelivery[] = [];
      const waiters: Array<() => void> = [];
      const nextDelivery = () =>
        new Promise<void>((resolve) => {
          waiters.push(resolve);
        });
      const deliver = (delivery: RecoveryDelivery) => {
        deliveries.push(delivery);
        waiters.shift()?.();
      };

      const managerA = await createAuthManager({
        adapter: new MongoAdapter(connectOptions),
        authTypes: ["credentials", "recovery"],
        recovery: { deliver }
      });
      const managerB = await createAuthManager({
        adapter: new MongoAdapter(connectOptions),
        authTypes: ["credentials", "recovery"],
        recovery: { deliver }
      });

      try {
        let delivered = nextDelivery();
        await managerA.recovery.request("twomanagers@example.com");
        await delivered;
        delivered = nextDelivery();
        await managerB.recovery.request("twomanagers@example.com");
        await delivered;
        expect(deliveries).toHaveLength(2);

        // The token from manager A was superseded by manager B's request.
        const stale = await managerB.recovery.confirm(deliveries[0].token, `Rk9!-${randomUUID()}`);
        expect(stale.httpCode).toBe(400);

        const newPassword = `Rk9!-${randomUUID()}`;
        const fresh = await managerA.recovery.confirm(deliveries[1].token, newPassword);
        expect(fresh.success).toBe(true);

        const login = await managerB.credentials.login("twomanagers@example.com", newPassword);
        expect(login.success).toBe(true);
      } finally {
        await managerA.disconnectDB();
        await managerB.disconnectDB();
      }
    });

    // Email verification shares the action token store with recovery.
    describe("email verification", () => {
      const expiresAt = () => new Date(Date.now() + 60_000);

      async function createVerifiedStateCollection(): Promise<
        Collection<IMongoAccountSecurityDoc>
      > {
        const collection = await database.createCollection<IMongoAccountSecurityDoc>(
          accountSecurityCollectionName,
          {
            validator: {
              $jsonSchema: {
                bsonType: "object",
                required: ["user_id", "status", "email_verified_at", "updated_at"],
                properties: {
                  user_id: { bsonType: "objectId" },
                  status: { enum: ["active", "pending_email_verification", "disabled"] },
                  email_verified_at: { bsonType: ["date", "null"] },
                  updated_at: { bsonType: "date" }
                }
              }
            }
          }
        );
        await collection.createIndex({ user_id: 1 }, { unique: true });
        return collection;
      }

      async function userWithState(
        states: Collection<IMongoAccountSecurityDoc>,
        label: string,
        status: IMongoAccountSecurityDoc["status"]
      ): Promise<string> {
        const userId = await createUser(label);
        await states.insertOne({
          user_id: new ObjectId(userId),
          status,
          email_verified_at: null,
          updated_at: new Date()
        });
        return userId;
      }

      async function issue(repo: MongoActionTokenRepo, userId: string, selector: string) {
        const token = await repo.createSuperseding({
          userId,
          purpose: "email_verification",
          selector,
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        expect(token).not.toBeNull();
      }

      it("marks a pending account active and verified, and spends the token", async () => {
        const tokens = await createActionTokenCollection();
        const states = await createVerifiedStateCollection();
        const repo = new MongoActionTokenRepo(
          tokens,
          database.collection(userCollectionName),
          undefined,
          states
        );
        const userId = await userWithState(states, "verify_pending", "pending_email_verification");
        await issue(repo, userId, "sel-a");

        const commit = { selector: "sel-a", purpose: "email_verification" as const, userId };
        await expect(repo.commitEmailVerification(commit)).resolves.toEqual({
          ok: true,
          previousStatus: "pending_email_verification",
          alreadyVerified: false
        });

        const state = await states.findOne({ user_id: new ObjectId(userId) });
        expect(state?.status).toBe("active");
        expect(state?.email_verified_at).toBeInstanceOf(Date);
        await expect(repo.commitEmailVerification(commit)).resolves.toEqual({
          ok: false,
          reason: "already_used"
        });
      });

      it("keeps an existing verification timestamp", async () => {
        const tokens = await createActionTokenCollection();
        const states = await createVerifiedStateCollection();
        const repo = new MongoActionTokenRepo(
          tokens,
          database.collection(userCollectionName),
          undefined,
          states
        );
        const userId = await userWithState(states, "verify_twice", "active");
        const verifiedAt = new Date("2026-01-01T00:00:00Z");
        await states.updateOne(
          { user_id: new ObjectId(userId) },
          { $set: { email_verified_at: verifiedAt } }
        );
        await issue(repo, userId, "sel-t");

        await expect(
          repo.commitEmailVerification({ selector: "sel-t", purpose: "email_verification", userId })
        ).resolves.toMatchObject({ ok: true, alreadyVerified: true });
        expect(
          (await states.findOne({ user_id: new ObjectId(userId) }))?.email_verified_at
        ).toEqual(verifiedAt);
      });

      it("lets exactly one of many concurrent confirmations succeed", async () => {
        const tokens = await createActionTokenCollection();
        const states = await createVerifiedStateCollection();
        const repo = new MongoActionTokenRepo(
          tokens,
          database.collection(userCollectionName),
          undefined,
          states
        );
        const userId = await userWithState(states, "verify_race", "pending_email_verification");
        await issue(repo, userId, "sel-race");

        const outcomes = await Promise.all(
          Array.from({ length: 5 }, () =>
            repo.commitEmailVerification({
              selector: "sel-race",
              purpose: "email_verification",
              userId
            })
          )
        );

        expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
      });

      it("refuses a disabled account and puts the token back", async () => {
        const tokens = await createActionTokenCollection();
        const states = await createVerifiedStateCollection();
        const repo = new MongoActionTokenRepo(
          tokens,
          database.collection(userCollectionName),
          undefined,
          states
        );
        const userId = await userWithState(states, "verify_disabled", "disabled");
        await issue(repo, userId, "sel-d");

        await expect(
          repo.commitEmailVerification({ selector: "sel-d", purpose: "email_verification", userId })
        ).resolves.toEqual({ ok: false, reason: "not_permitted" });

        const state = await states.findOne({ user_id: new ObjectId(userId) });
        expect(state?.status).toBe("disabled");
        expect(state?.email_verified_at).toBeNull();
        expect((await repo.findBySelector("sel-d", "email_verification"))?.usedAt).toBeNull();
      });

      it("puts the token back when the account write fails, so the user can retry", async () => {
        const tokens = await createActionTokenCollection();
        const states = await createVerifiedStateCollection();
        const failingStates = new Proxy(states, {
          get(obj, prop) {
            if (prop === "findOneAndUpdate")
              return () => Promise.reject(new Error("socket closed"));
            const value: unknown = Reflect.get(obj, prop, obj);
            return typeof value === "function"
              ? (value as (...args: unknown[]) => unknown).bind(obj)
              : value;
          }
        });
        const users = database.collection<IMongoUserDoc>(userCollectionName);
        const failing = new MongoActionTokenRepo(tokens, users, undefined, failingStates);
        const working = new MongoActionTokenRepo(tokens, users, undefined, states);
        const userId = await userWithState(states, "verify_fail", "pending_email_verification");
        await issue(working, userId, "sel-f");
        const commit = { selector: "sel-f", purpose: "email_verification" as const, userId };

        await expect(failing.commitEmailVerification(commit)).resolves.toEqual({
          ok: false,
          reason: "update_failed"
        });
        expect((await states.findOne({ user_id: new ObjectId(userId) }))?.status).toBe(
          "pending_email_verification"
        );

        await expect(working.commitEmailVerification(commit)).resolves.toMatchObject({ ok: true });
      });

      it("verifies an account end to end through the public API", async () => {
        await createActionTokenCollection();
        await createVerifiedStateCollection();

        const deliveries: EmailVerificationDelivery[] = [];
        let delivered!: () => void;
        const firstDelivery = new Promise<void>((resolve) => {
          delivered = resolve;
        });

        const auth = await createAuthManager({
          adapter: new MongoAdapter({
            mongoUri,
            userCollectionName,
            accountSecurityCollectionName,
            actionTokenCollectionName
          }),
          authTypes: ["credentials", "emailVerification"],
          accountSecurity: true,
          emailVerification: {
            deliver: (delivery) => {
              deliveries.push(delivery);
              delivered();
            },
            allowedRedirectUrls: ["https://app.example/welcome"],
            baseUrl: "https://app.example/verify",
            requireVerifiedEmailFor: ["login"]
          }
        });

        try {
          const password = `Rk9!-${randomUUID()}`;
          const signup = await auth.credentials.signup(
            "verifyme@example.com",
            "verifyme",
            password
          );
          expect(signup.httpCode).toBe(201);

          // requireOnSignup is off, so the app asks for a token itself.
          const blocked = await auth.credentials.login("verifyme@example.com", password);
          expect(blocked.httpCode).toBe(403);

          const rejected = await auth.emailVerification.request("verifyme@example.com", {
            redirectUrl: "https://evil.example/"
          });
          expect(rejected.httpCode).toBe(400);

          const requested = await auth.emailVerification.request("verifyme@example.com", {
            redirectUrl: "https://app.example/welcome"
          });
          expect(requested.httpCode).toBe(202);
          await firstDelivery;
          expect(deliveries[0].redirectUrl).toBe("https://app.example/welcome");

          const confirmed = await auth.emailVerification.confirm(deliveries[0].token);
          expect(confirmed.success).toBe(true);

          const login = await auth.credentials.login("verifyme@example.com", password);
          expect(login.success).toBe(true);
        } finally {
          await auth.disconnectDB();
        }
      });
    });
  });
});
