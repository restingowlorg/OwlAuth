import { randomUUID } from "crypto";
import { Pool } from "pg";
import { initPostgres } from "./db";
import { PostgresUserRepository } from "../../../repositories/postgresql/user.repo";
import { PostgresAccountSecurityRepository } from "../../../repositories/postgresql/account.security.repo";
import { PostgresActionTokenRepository } from "../../../repositories/postgresql/action.token.repo";
import { PostgresMagicLinkRepository } from "../../../repositories/postgresql/magic.link.repo";
import { EmailVerificationDelivery, RecoveryDelivery } from "../../../core/types";
import { ActionTokenPurpose, DuplicateUserError } from "../../../repositories/contracts";
import { createAuthManager } from "../../../core/auth.manager";
import { PostgresAdapter } from "./adapter";
import { BcryptAdapter } from "../../security/bcrypt.adapter";

const configuredPostgresUrl = process.env.POSTGRES_TEST_URL;
const postgresUrl = configuredPostgresUrl ?? "postgresql://127.0.0.1:5432/owlauth_test";
const runIntegrationTests = process.env.RUN_DATABASE_INTEGRATION_TESTS === "true";
const integrationDescribe = runIntegrationTests ? describe : describe.skip;
const schema = "owlauth_integration";
const userTable = "users";
const accountSecurityTable = "account_security";

if (runIntegrationTests && !configuredPostgresUrl) {
  throw new Error("POSTGRES_TEST_URL is required when RUN_DATABASE_INTEGRATION_TESTS is true");
}

integrationDescribe("PostgreSQL adapter integration", () => {
  const pool = new Pool({ connectionString: postgresUrl });

  async function createUserTable(options?: { usernameUnique?: boolean }): Promise<void> {
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.query(`CREATE SCHEMA ${schema}`);
    await pool.query(`
      CREATE TABLE ${schema}.${userTable} (
        id BIGSERIAL PRIMARY KEY,
        email TEXT NOT NULL,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(
      `CREATE UNIQUE INDEX users_email_unique_idx ON ${schema}.${userTable} (email)`
    );

    if (options?.usernameUnique ?? true) {
      await pool.query(
        `CREATE UNIQUE INDEX users_username_unique_idx ON ${schema}.${userTable} (username)`
      );
    }
  }

  async function createAccountSecurityTable(options?: {
    userIdUnique?: boolean;
    withForeignKey?: boolean;
    withStatusCheck?: boolean;
    statusValues?: readonly string[];
  }): Promise<void> {
    const foreignKey =
      (options?.withForeignKey ?? true)
        ? `REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE`
        : "";

    const statusValues = options?.statusValues ?? [
      "active",
      "pending_email_verification",
      "disabled"
    ];

    const statusCheck =
      (options?.withStatusCheck ?? true)
        ? `CHECK (status IN (${statusValues.map((value) => `'${value}'`).join(",")}))`
        : "";

    await pool.query(`
      CREATE TABLE ${schema}.${accountSecurityTable} (
        id                BIGSERIAL PRIMARY KEY,
        user_id           BIGINT NOT NULL ${foreignKey},
        status            TEXT NOT NULL ${statusCheck},
        email_verified_at TIMESTAMPTZ NULL,
        updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    if (options?.userIdUnique ?? true) {
      await pool.query(
        `CREATE UNIQUE INDEX account_security_user_id_unique_idx
           ON ${schema}.${accountSecurityTable} (user_id)`
      );
    }
  }

  beforeEach(async () => {
    await createUserTable();
  });

  afterAll(async () => {
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.end();
  });

  it("connects when the required user schema and unique indexes exist", async () => {
    const db = await initPostgres({
      postgresUrl,
      userSchema: schema,
      userTableName: userTable,
      authTypes: ["credentials"]
    });

    await expect(db.userRepo.findByEmail("missing@example.com")).resolves.toBeNull();
    await db.close();
  });

  it("rejects a schema that is missing the username unique index", async () => {
    await createUserTable({ usernameUnique: false });

    await expect(
      initPostgres({
        postgresUrl,
        userSchema: schema,
        userTableName: userTable,
        authTypes: ["credentials"]
      })
    ).rejects.toThrow(
      "must have a non-partial single-column unique index or constraint on 'username'"
    );
  });

  it("maps a concurrent unique-key race to DuplicateUserError", async () => {
    const users = new PostgresUserRepository(schema, userTable, pool);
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
    const connectOptions = {
      postgresUrl,
      userSchema: schema,
      userTableName: userTable,
      accountSecuritySchema: schema,
      accountSecurityTableName: accountSecurityTable,
      authTypes: ["credentials" as const]
    };

    it("connects when the account security schema is valid", async () => {
      await createAccountSecurityTable();

      const db = await initPostgres({ ...connectOptions, accountSecurity: true });

      expect(db.accountSecurityRepo).toBeDefined();
      await db.close();
    });

    it("does not build the repository when the feature is disabled", async () => {
      const db = await initPostgres({ ...connectOptions, accountSecurity: false });

      expect(db.accountSecurityRepo).toBeUndefined();
      await db.close();
    });

    it("rejects a missing account security table", async () => {
      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        `Table '${schema}.${accountSecurityTable}' does not exist`
      );
    });

    it("rejects a schema that is missing the user_id unique index", async () => {
      await createAccountSecurityTable({ userIdUnique: false });

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must have a non-partial single-column unique index or constraint on 'user_id'"
      );
    });

    it("rejects a schema that is missing the user_id foreign key", async () => {
      await createAccountSecurityTable({ withForeignKey: false });

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        `must have a foreign key 'user_id' referencing '${schema}.${userTable}.id'`
      );
    });

    it("rejects a status column with no CHECK constraint", async () => {
      await createAccountSecurityTable({ withStatusCheck: false });

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly"
      );
    });

    // An otherwise-valid constraint that permits a fourth status still contradicts what the
    // migration and documentation promise, so startup must reject it.
    it("rejects an otherwise-valid four-value CHECK constraint", async () => {
      await createAccountSecurityTable({
        statusValues: ["active", "pending_email_verification", "disabled", "suspended"]
      });

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly"
      );
    });

    // Contains exactly the three expected literals, but leaves `status` unconstrained:
    // status = 'suspended', note = 'disabled' satisfies it.
    it("rejects a compound constraint that only appears to restrict status", async () => {
      await pool.query(`
        CREATE TABLE ${schema}.${accountSecurityTable} (
          id                BIGSERIAL PRIMARY KEY,
          user_id           BIGINT NOT NULL REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE,
          status            TEXT NOT NULL,
          note              TEXT NULL,
          email_verified_at TIMESTAMPTZ NULL,
          updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          CONSTRAINT account_security_status_check
            CHECK (status = 'active' OR note IN ('pending_email_verification','disabled'))
        )
      `);
      await pool.query(
        `CREATE UNIQUE INDEX account_security_user_id_unique_idx
           ON ${schema}.${accountSecurityTable} (user_id)`
      );

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly"
      );
    });

    it("accepts a native enum column with exactly the three labels", async () => {
      await pool.query(
        `CREATE TYPE ${schema}.account_status AS ENUM ('active','pending_email_verification','disabled')`
      );
      await pool.query(`
        CREATE TABLE ${schema}.${accountSecurityTable} (
          id                BIGSERIAL PRIMARY KEY,
          user_id           BIGINT NOT NULL REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE,
          status            ${schema}.account_status NOT NULL,
          email_verified_at TIMESTAMPTZ NULL,
          updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query(
        `CREATE UNIQUE INDEX account_security_user_id_unique_idx
           ON ${schema}.${accountSecurityTable} (user_id)`
      );

      const db = await initPostgres({ ...connectOptions, accountSecurity: true });

      expect(db.accountSecurityRepo).toBeDefined();
      await db.close();
    });

    it("rejects a native enum carrying an extra label", async () => {
      await pool.query(
        `CREATE TYPE ${schema}.account_status AS ENUM ('active','pending_email_verification','disabled','suspended')`
      );
      await pool.query(`
        CREATE TABLE ${schema}.${accountSecurityTable} (
          id                BIGSERIAL PRIMARY KEY,
          user_id           BIGINT NOT NULL REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE,
          status            ${schema}.account_status NOT NULL,
          email_verified_at TIMESTAMPTZ NULL,
          updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      await pool.query(
        `CREATE UNIQUE INDEX account_security_user_id_unique_idx
           ON ${schema}.${accountSecurityTable} (user_id)`
      );

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly"
      );
    });

    it("rejects a CHECK constraint missing one of the three values", async () => {
      await createAccountSecurityTable({
        statusValues: ["active", "disabled"]
      });

      await expect(initPostgres({ ...connectOptions, accountSecurity: true })).rejects.toThrow(
        "must restrict 'status' to exactly"
      );
    });

    it("confirms a four-value constraint really would store the unsupported status", async () => {
      // Demonstrates what the startup check is protecting against: the datastore accepts
      // 'suspended', which the service layer then has to deny at runtime.
      await createAccountSecurityTable({
        statusValues: ["active", "pending_email_verification", "disabled", "suspended"]
      });

      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: "superset@example.com",
        username: "superset_user",
        passwordHash: "hash"
      });

      await expect(
        pool.query(
          `INSERT INTO ${schema}.${accountSecurityTable} (user_id, status, updated_at)
           VALUES ($1, 'suspended', NOW())`,
          [user.id]
        )
      ).resolves.toBeDefined();
    });

    it("confirms an unconstrained column really would accept an invalid status", async () => {
      // Demonstrates why the startup check exists: without the constraint the datastore
      // happily stores a typo, which the service layer must then refuse to honour.
      await createAccountSecurityTable({ withStatusCheck: false });

      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: "typo@example.com",
        username: "typo_user",
        passwordHash: "hash"
      });

      await expect(
        pool.query(
          `INSERT INTO ${schema}.${accountSecurityTable} (user_id, status, updated_at)
           VALUES ($1, 'disable', NOW())`,
          [user.id]
        )
      ).resolves.toBeDefined();
    });

    it("rejects an invalid status once the CHECK constraint is present", async () => {
      await createAccountSecurityTable();

      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: "checked@example.com",
        username: "checked_user",
        passwordHash: "hash"
      });

      await expect(
        pool.query(
          `INSERT INTO ${schema}.${accountSecurityTable} (user_id, status, updated_at)
           VALUES ($1, 'disable', NOW())`,
          [user.id]
        )
      ).rejects.toThrow();
    });

    it("round-trips an account security record", async () => {
      await createAccountSecurityTable();

      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: "state@example.com",
        username: "state_user",
        passwordHash: "hash"
      });

      const accountSecurity = new PostgresAccountSecurityRepository(
        schema,
        accountSecurityTable,
        pool
      );

      const created = await accountSecurity.create({
        userId: user.id,
        status: "active",
        emailVerifiedAt: null
      });
      expect(created.status).toBe("active");
      expect(created.userId).toBe(user.id);

      const found = await accountSecurity.findByUserId(user.id);
      expect(found?.status).toBe("active");
      expect(found?.emailVerifiedAt).toBeNull();
      expect(found?.updatedAt).toBeInstanceOf(Date);
    });

    // The guarantee the feature rests on, end to end against a real database: a user with
    // no state record cannot authenticate, and gains access the moment one exists.
    it("denies authentication until a state record exists", async () => {
      await createAccountSecurityTable();

      const crypto = new BcryptAdapter();
      const password = "CorrectHorseBatteryStaple!2026";
      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: "unprovisioned@example.com",
        username: "unprovisioned",
        passwordHash: await crypto.hashPassword(password)
      });

      const auth = await createAuthManager({
        adapter: new PostgresAdapter({
          postgresUrl,
          userSchema: schema,
          userTableName: userTable,
          accountSecuritySchema: schema,
          accountSecurityTableName: accountSecurityTable
        }),
        authTypes: ["credentials"],
        accountSecurity: true
      });

      try {
        const denied = await auth.credentials.login("unprovisioned@example.com", password);
        expect(denied.success).toBe(false);
        expect(denied.httpCode).toBe(401);
        expect(denied.message).toBe("Invalid credentials.");

        await pool.query(
          `INSERT INTO ${schema}.${accountSecurityTable} (user_id, status, updated_at)
           VALUES ($1, 'active', NOW())`,
          [user.id]
        );

        const allowed = await auth.credentials.login("unprovisioned@example.com", password);
        expect(allowed.success).toBe(true);
        expect(allowed.httpCode).toBe(200);
      } finally {
        await auth.disconnectDB();
      }
    });

    it("returns null for a user that has no record", async () => {
      await createAccountSecurityTable();

      const accountSecurity = new PostgresAccountSecurityRepository(
        schema,
        accountSecurityTable,
        pool
      );

      await expect(accountSecurity.findByUserId("999999")).resolves.toBeNull();
    });
  });

  describe("password recovery", () => {
    const actionTokenTable = "action_tokens";
    const purpose: ActionTokenPurpose = "password_recovery";

    async function createActionTokenTable(options?: {
      selectorUnique?: boolean;
      withForeignKey?: boolean;
      withPurposeCheck?: boolean;
      purposeValues?: readonly string[];
    }): Promise<void> {
      const foreignKey =
        (options?.withForeignKey ?? true)
          ? `REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE`
          : "";

      const purposeValues = options?.purposeValues ?? [purpose];
      const purposeCheck =
        (options?.withPurposeCheck ?? true)
          ? `CHECK (purpose IN (${purposeValues.map((value) => `'${value}'`).join(",")}))`
          : "";

      await pool.query(`
        CREATE TABLE ${schema}.${actionTokenTable} (
          id          BIGSERIAL PRIMARY KEY,
          user_id     BIGINT NOT NULL ${foreignKey},
          purpose     TEXT NOT NULL ${purposeCheck},
          selector    TEXT NOT NULL,
          token_hash  TEXT NOT NULL,
          expires_at  TIMESTAMPTZ NOT NULL,
          used_at     TIMESTAMPTZ NULL,
          created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);

      if (options?.selectorUnique ?? true) {
        await pool.query(
          `CREATE UNIQUE INDEX action_tokens_selector_unique_idx
             ON ${schema}.${actionTokenTable} (selector)`
        );
      }
    }

    const connectOptions = {
      postgresUrl,
      userSchema: schema,
      userTableName: userTable,
      actionTokenSchema: schema,
      actionTokenTableName: actionTokenTable
    };

    async function createUser(label: string): Promise<string> {
      const users = new PostgresUserRepository(schema, userTable, pool);
      const user = await users.create({
        email: `${label}@example.com`,
        username: label,
        passwordHash: "hash"
      });
      return user.id;
    }

    function tokenRepo(): PostgresActionTokenRepository {
      return new PostgresActionTokenRepository(schema, actionTokenTable, pool, schema, userTable);
    }

    it("connects when the action token schema is valid", async () => {
      await createActionTokenTable();

      const db = await initPostgres({
        ...connectOptions,
        authTypes: ["credentials", "recovery"]
      });

      expect(db.actionTokenRepo).toBeDefined();
      await db.close();
    });

    it("does not build the repository when recovery is not enabled", async () => {
      const db = await initPostgres({ ...connectOptions, authTypes: ["credentials"] });

      expect(db.actionTokenRepo).toBeUndefined();
      await db.close();
    });

    it("rejects a missing action token table", async () => {
      await expect(
        initPostgres({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow(`Table '${schema}.${actionTokenTable}' does not exist`);
    });

    it("rejects a table without a unique selector", async () => {
      await createActionTokenTable({ selectorUnique: false });

      await expect(
        initPostgres({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow(
        "must have a non-partial single-column unique index or constraint on 'selector'"
      );
    });

    it("rejects a table without the user_id foreign key", async () => {
      await createActionTokenTable({ withForeignKey: false });

      await expect(
        initPostgres({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow(
        `must have a foreign key 'user_id' referencing '${schema}.${userTable}.id'`
      );
    });

    it("rejects a purpose column with no CHECK constraint", async () => {
      await createActionTokenTable({ withPurposeCheck: false });

      await expect(
        initPostgres({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow("must restrict 'purpose' to values from");
    });

    it("rejects a purpose constraint that permits an unknown purpose", async () => {
      await createActionTokenTable({ purposeValues: [purpose, "email_change"] });

      await expect(
        initPostgres({ ...connectOptions, authTypes: ["credentials", "recovery"] })
      ).rejects.toThrow("must restrict 'purpose' to values from");
    });

    // The acceptance criterion the whole design rests on, against a real database: of many
    // simultaneous attempts to spend one token, exactly one is told it succeeded.
    it("lets exactly one of many concurrent consumers spend a token", async () => {
      await createActionTokenTable();
      const userId = await createUser("race_user");
      const tokens = tokenRepo();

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
      await createActionTokenTable();
      const userId = await createUser("expired_user");
      const tokens = tokenRepo();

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
      await createActionTokenTable();
      const userId = await createUser("dup_selector_user");
      const tokens = tokenRepo();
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
      await createActionTokenTable();
      const userId = await createUser("invalidate_user");
      const otherId = await createUser("other_user");
      const tokens = tokenRepo();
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
      await createActionTokenTable();
      const userId = await createUser("supersede_user");
      const tokens = tokenRepo();
      const expiresAt = new Date(Date.now() + 60_000);

      // Seed an existing token.
      await tokens.create({ userId, purpose, selector: "old-sel", tokenHash: "h", expiresAt });

      const newToken = await tokens.createSuperseding({
        userId,
        purpose,
        selector: "new-sel",
        tokenHash: "h2",
        expiresAt
      });

      expect(newToken).not.toBeNull();
      // The old token is now spent.
      await expect(tokens.consume("old-sel", purpose)).resolves.toBe(false);
      // Only the new token is live.
      await expect(tokens.consume("new-sel", purpose)).resolves.toBe(true);
    });

    // Regression: two concurrent request() calls must not each leave a live token.
    it("two concurrent createSuperseding calls leave at most one live token", async () => {
      await createActionTokenTable();
      const userId = await createUser("concurrent_supersede_user");
      const tokens = tokenRepo();
      const expiresAt = new Date(Date.now() + 60_000);

      const [a, b] = await Promise.all([
        tokens.createSuperseding({
          userId,
          purpose,
          selector: "sel-a",
          tokenHash: "ha",
          expiresAt
        }),
        tokens.createSuperseding({ userId, purpose, selector: "sel-b", tokenHash: "hb", expiresAt })
      ]);

      expect(a).not.toBeNull();
      expect(b).not.toBeNull();

      // The transaction guarantees exactly one token survives as live.
      const liveA = await tokens.consume("sel-a", purpose);
      const liveB = await tokens.consume("sel-b", purpose);
      expect([liveA, liveB].filter(Boolean)).toHaveLength(1);
    });

    describe("coordination between confirmation and issuance", () => {
      // Each repository instance stands in for a separate manager sharing the database.
      const expiresAt = () => new Date(Date.now() + 60_000);
      const magicLinkTable = "magic_links";

      async function storedPassword(userId: string): Promise<string> {
        const { rows } = await pool.query<{ password: string }>(
          `SELECT password FROM ${schema}.${userTable} WHERE id = $1`,
          [userId]
        );
        return rows[0].password;
      }

      async function createMagicLinkTable(): Promise<void> {
        await pool.query(`
          CREATE TABLE ${schema}.${magicLinkTable} (
            id          BIGSERIAL PRIMARY KEY,
            user_id     BIGINT NOT NULL REFERENCES ${schema}.${userTable}(id) ON DELETE CASCADE,
            lookup_key  TEXT NOT NULL UNIQUE,
            token_hash  TEXT NOT NULL,
            expires_at  TIMESTAMPTZ NOT NULL,
            used_at     TIMESTAMPTZ NULL,
            created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
          )
        `);
      }

      async function insertMagicLink(userId: string, lookupKey: string): Promise<void> {
        await pool.query(
          `INSERT INTO ${schema}.${magicLinkTable} (user_id, lookup_key, token_hash, expires_at)
           VALUES ($1, $2, 'h', NOW() + INTERVAL '10 minutes')`,
          [userId, lookupKey]
        );
      }

      async function linkUsedAt(lookupKey: string): Promise<Date | null> {
        const { rows } = await pool.query<{ used_at: Date | null }>(
          `SELECT used_at FROM ${schema}.${magicLinkTable} WHERE lookup_key = $1`,
          [lookupKey]
        );
        return rows[0].used_at;
      }

      /** Wait until some session is blocked on a lock while running SQL matching `pattern`. */
      async function waitForBlocked(pattern: string): Promise<void> {
        for (let attempt = 0; attempt < 200; attempt++) {
          const { rows } = await pool.query<{ count: string }>(
            `SELECT count(*) FROM pg_stat_activity
              WHERE wait_event_type = 'Lock' AND query ILIKE $1`,
            [`%${pattern}%`]
          );
          if (Number(rows[0].count) > 0) return;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        throw new Error(`No session became blocked on: ${pattern}`);
      }

      it("only one of two concurrent issuances through different instances can change the password", async () => {
        await createActionTokenTable();
        const userId = await createUser("concurrent_instances_user");
        const managerA = tokenRepo();
        const managerB = tokenRepo();

        await Promise.all([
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
        await expect(storedPassword(userId)).resolves.toBe(outcomes[0].ok ? "hash-a" : "hash-b");
      });

      // The race from review: a new token is issued while an earlier confirmation's password
      // write is still pending. The new issuance must wait for that confirmation to commit,
      // so it cannot be redeemed first and then overwritten, and is not retired by it.
      it("holds a new issuance back until a pending password write commits", async () => {
        await createActionTokenTable();
        const userId = await createUser("delayed_write_user");
        const managerA = tokenRepo();
        const managerB = tokenRepo();

        await managerA.createSuperseding({
          userId,
          purpose,
          selector: "sel-a",
          tokenHash: "ha",
          expiresAt: expiresAt()
        });

        // Hold the user row so A's password write blocks inside its transaction.
        const blocker = await pool.connect();
        const finished: string[] = [];
        try {
          await blocker.query("BEGIN");
          await blocker.query(`SELECT id FROM ${schema}.${userTable} WHERE id = $1 FOR UPDATE`, [
            userId
          ]);

          const pendingA = managerA
            .commitRecovery({ selector: "sel-a", purpose, userId, passwordHash: "hash-a" })
            .then((outcome) => {
              finished.push("confirm-a");
              return outcome;
            });
          await waitForBlocked("SET password");

          const pendingB = managerB
            .createSuperseding({
              userId,
              purpose,
              selector: "sel-b",
              tokenHash: "hb",
              expiresAt: expiresAt()
            })
            .then((token) => {
              finished.push("issue-b");
              return token;
            });
          await waitForBlocked("pg_advisory_xact_lock");
          expect(finished).toEqual([]);

          await blocker.query("COMMIT");

          await expect(pendingA).resolves.toEqual({ ok: true, magicLinksInvalidated: false });
          await expect(pendingB).resolves.not.toBeNull();
          expect(finished).toEqual(["confirm-a", "issue-b"]);
        } finally {
          await blocker.query("ROLLBACK").catch(() => undefined);
          blocker.release();
        }

        // B was issued after A committed, so A did not retire it and it still works.
        await expect(
          managerB.commitRecovery({ selector: "sel-b", purpose, userId, passwordHash: "hash-b" })
        ).resolves.toEqual({ ok: true, magicLinksInvalidated: false });
        await expect(storedPassword(userId)).resolves.toBe("hash-b");
      });

      it("rolls everything back when revoking an existing magic link fails", async () => {
        await createActionTokenTable();
        await createMagicLinkTable();
        const userId = await createUser("revocation_failure_user");
        await insertMagicLink(userId, "existing-link");
        const tokens = new PostgresActionTokenRepository(
          schema,
          actionTokenTable,
          pool,
          schema,
          userTable,
          schema,
          magicLinkTable
        );
        await tokens.createSuperseding({
          userId,
          purpose,
          selector: "sel",
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        const commit = { selector: "sel", purpose, userId, passwordHash: "new-hash" };

        await pool.query(`
          CREATE FUNCTION ${schema}.block_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN RAISE EXCEPTION 'revocation blocked'; END $$
        `);
        await pool.query(`
          CREATE TRIGGER block_revocation BEFORE UPDATE ON ${schema}.${magicLinkTable}
          FOR EACH ROW EXECUTE FUNCTION ${schema}.block_revocation()
        `);

        await expect(tokens.commitRecovery(commit)).resolves.toEqual({
          ok: false,
          reason: "revocation_failed"
        });
        await expect(storedPassword(userId)).resolves.toBe("hash");
        await expect(linkUsedAt("existing-link")).resolves.toBeNull();

        // Nothing was spent, so the same token works once revocation can succeed.
        await pool.query(`DROP TRIGGER block_revocation ON ${schema}.${magicLinkTable}`);
        await expect(tokens.commitRecovery(commit)).resolves.toEqual({
          ok: true,
          magicLinksInvalidated: true
        });
        await expect(storedPassword(userId)).resolves.toBe("new-hash");
        await expect(linkUsedAt("existing-link")).resolves.toBeInstanceOf(Date);
      });

      // The race from review: a login manager issues a link after recovery has revoked the
      // user's links but before it commits the new password. Issuance must wait for that
      // commit, so the link is issued after the password changed rather than slipping in.
      it("holds a new magic link back until a pending recovery commits", async () => {
        await createActionTokenTable();
        await createMagicLinkTable();
        const userId = await createUser("link_during_recovery_user");
        await insertMagicLink(userId, "existing-link");
        const tokens = new PostgresActionTokenRepository(
          schema,
          actionTokenTable,
          pool,
          schema,
          userTable,
          schema,
          magicLinkTable
        );
        const loginLinks = new PostgresMagicLinkRepository(schema, magicLinkTable, pool);
        await tokens.createSuperseding({
          userId,
          purpose,
          selector: "sel",
          tokenHash: "h",
          expiresAt: expiresAt()
        });

        // A deferred trigger holds recovery at COMMIT, after its revocation step, until the
        // test releases `holdKey`.
        const holdKey = 4242;
        await pool.query(`
          CREATE FUNCTION ${schema}.hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN PERFORM pg_advisory_xact_lock(${holdKey}); RETURN NULL; END $$
        `);
        await pool.query(`
          CREATE CONSTRAINT TRIGGER hold_commit AFTER UPDATE ON ${schema}.${userTable}
          DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW EXECUTE FUNCTION ${schema}.hold_commit()
        `);

        const blocker = await pool.connect();
        const finished: string[] = [];
        try {
          await blocker.query("SELECT pg_advisory_lock($1)", [holdKey]);

          const pendingRecovery = tokens
            .commitRecovery({ selector: "sel", purpose, userId, passwordHash: "new-hash" })
            .then((outcome) => {
              finished.push("recovery");
              return outcome;
            });
          await waitForBlocked("COMMIT");

          const pendingLink = loginLinks
            .create({
              userId,
              lookupKey: "issued-during-recovery",
              tokenHash: "h",
              expiresAt: expiresAt()
            })
            .then((link) => {
              finished.push("link");
              return link;
            });
          await waitForBlocked("pg_advisory_xact_lock(hashtext");
          expect(finished).toEqual([]);

          await blocker.query("SELECT pg_advisory_unlock($1)", [holdKey]);

          await expect(pendingRecovery).resolves.toEqual({
            ok: true,
            magicLinksInvalidated: true
          });
          await pendingLink;
          expect(finished).toEqual(["recovery", "link"]);
        } finally {
          await blocker.query("SELECT pg_advisory_unlock_all()").catch(() => undefined);
          blocker.release();
        }

        await expect(storedPassword(userId)).resolves.toBe("new-hash");
        await expect(linkUsedAt("existing-link")).resolves.toBeInstanceOf(Date);
        // Committed only after the new password, so it is a post-recovery link and stays valid.
        await expect(linkUsedAt("issued-during-recovery")).resolves.toBeNull();
      });

      // A recovery-only manager sharing the database with a magic-link login manager. The
      // table is named explicitly, as the README requires when magicLink is not enabled.
      it("lets a recovery-only manager revoke links issued by another manager", async () => {
        await createActionTokenTable();
        await createMagicLinkTable();

        const crypto = new BcryptAdapter();
        const users = new PostgresUserRepository(schema, userTable, pool);
        const user = await users.create({
          email: "sharedlinks@example.com",
          username: "sharedlinks",
          passwordHash: await crypto.hashPassword("OriginalPassword!2026-unused")
        });
        await insertMagicLink(user.id, "login-manager-link");

        const deliveries: RecoveryDelivery[] = [];
        let delivered!: () => void;
        const firstDelivery = new Promise<void>((resolve) => {
          delivered = resolve;
        });
        const auth = await createAuthManager({
          adapter: new PostgresAdapter({
            ...connectOptions,
            magicLinkSchema: schema,
            magicLinkTableName: magicLinkTable
          }),
          authTypes: ["credentials", "recovery"],
          recovery: {
            deliver: (delivery) => {
              deliveries.push(delivery);
              delivered();
            }
          }
        });

        try {
          await auth.recovery.request("sharedlinks@example.com");
          await firstDelivery;

          const confirmed = await auth.recovery.confirm(
            deliveries[0].token,
            `Rk9!-${randomUUID()}`
          );

          expect(confirmed).toMatchObject({
            success: true,
            data: { magicLinksInvalidated: true }
          });
          await expect(linkUsedAt("login-manager-link")).resolves.toBeInstanceOf(Date);
        } finally {
          await auth.disconnectDB();
        }
      });
    });

    // End to end through the public API: request, deliver, confirm, then log in with the
    // new password. The second confirm with the same token must fail.
    it("recovers an account through the public API", async () => {
      await createActionTokenTable();

      const crypto = new BcryptAdapter();
      const users = new PostgresUserRepository(schema, userTable, pool);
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
        adapter: new PostgresAdapter(connectOptions),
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
        const { rows } = await pool.query<{ token_hash: string }>(
          `SELECT token_hash FROM ${schema}.${actionTokenTable}`
        );
        const verifier = deliveries[0].token.split(".")[1];
        expect(rows.every((row) => !row.token_hash.includes(verifier))).toBe(true);
      } finally {
        await auth.disconnectDB();
      }
    });

    // Email verification shares the action token store with recovery.
    describe("email verification", () => {
      const verificationPurposes = ["password_recovery", "email_verification"];
      const expiresAt = () => new Date(Date.now() + 60_000);

      const verificationConnectOptions = {
        ...connectOptions,
        accountSecuritySchema: schema,
        accountSecurityTableName: accountSecurityTable
      };

      function verifyingRepo(): PostgresActionTokenRepository {
        return new PostgresActionTokenRepository(
          schema,
          actionTokenTable,
          pool,
          schema,
          userTable,
          undefined,
          undefined,
          schema,
          accountSecurityTable
        );
      }

      async function stateOf(
        userId: string
      ): Promise<{ status: string; email_verified_at: Date | null }> {
        const { rows } = await pool.query<{ status: string; email_verified_at: Date | null }>(
          `SELECT status, email_verified_at FROM ${schema}.${accountSecurityTable} WHERE user_id = $1`,
          [userId]
        );
        return rows[0];
      }

      async function userWithState(label: string, status: string): Promise<string> {
        const userId = await createUser(label);
        await pool.query(
          `INSERT INTO ${schema}.${accountSecurityTable} (user_id, status) VALUES ($1, $2)`,
          [userId, status]
        );
        return userId;
      }

      async function issue(userId: string, selector: string): Promise<void> {
        const token = await verifyingRepo().createSuperseding({
          userId,
          purpose: "email_verification",
          selector,
          tokenHash: "h",
          expiresAt: expiresAt()
        });
        expect(token).not.toBeNull();
      }

      it("keeps a database migrated only for recovery starting while verification is off", async () => {
        await createActionTokenTable();
        await createAccountSecurityTable();

        const db = await initPostgres({
          ...verificationConnectOptions,
          authTypes: ["credentials", "recovery"],
          accountSecurity: true
        });
        expect(db.actionTokenRepo).toBeDefined();
        await db.close();
      });

      it("refuses to start verification until the purpose constraint is widened", async () => {
        await createActionTokenTable();
        await createAccountSecurityTable();

        await expect(
          initPostgres({
            ...verificationConnectOptions,
            authTypes: ["credentials", "emailVerification"],
            accountSecurity: true
          })
        ).rejects.toThrow("that include ('email_verification')");
      });

      it("starts verification once the constraint permits it", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();

        const db = await initPostgres({
          ...verificationConnectOptions,
          authTypes: ["credentials", "emailVerification"],
          accountSecurity: true
        });
        expect(db.actionTokenRepo).toBeDefined();
        await db.close();
      });

      it("marks a pending account active and verified in one commit", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();
        const userId = await userWithState("verify_pending", "pending_email_verification");
        await issue(userId, "sel-a");

        await expect(
          verifyingRepo().commitEmailVerification({
            selector: "sel-a",
            purpose: "email_verification",
            userId
          })
        ).resolves.toEqual({
          ok: true,
          previousStatus: "pending_email_verification",
          alreadyVerified: false
        });

        const state = await stateOf(userId);
        expect(state.status).toBe("active");
        expect(state.email_verified_at).toBeInstanceOf(Date);

        await expect(
          verifyingRepo().commitEmailVerification({
            selector: "sel-a",
            purpose: "email_verification",
            userId
          })
        ).resolves.toEqual({ ok: false, reason: "already_used" });
      });

      it("lets exactly one of many concurrent confirmations succeed", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();
        const userId = await userWithState("verify_race", "pending_email_verification");
        await issue(userId, "sel-race");

        const outcomes = await Promise.all(
          Array.from({ length: 5 }, () =>
            verifyingRepo().commitEmailVerification({
              selector: "sel-race",
              purpose: "email_verification",
              userId
            })
          )
        );

        expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
      });

      it("refuses a disabled account and leaves the token usable", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();
        const userId = await userWithState("verify_disabled", "disabled");
        await issue(userId, "sel-d");

        await expect(
          verifyingRepo().commitEmailVerification({
            selector: "sel-d",
            purpose: "email_verification",
            userId
          })
        ).resolves.toEqual({ ok: false, reason: "not_permitted" });

        const state = await stateOf(userId);
        expect(state.status).toBe("disabled");
        expect(state.email_verified_at).toBeNull();
        const token = await verifyingRepo().findBySelector("sel-d", "email_verification");
        expect(token?.usedAt).toBeNull();
      });

      it("rolls back the consume when the account write fails", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();
        const userId = await userWithState("verify_fail", "pending_email_verification");
        await issue(userId, "sel-f");

        await pool.query(`
          CREATE FUNCTION ${schema}.block_verify() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN RAISE EXCEPTION 'verification blocked'; END $$
        `);
        await pool.query(`
          CREATE TRIGGER block_verify BEFORE UPDATE ON ${schema}.${accountSecurityTable}
          FOR EACH ROW EXECUTE FUNCTION ${schema}.block_verify()
        `);

        const commit = { selector: "sel-f", purpose: "email_verification" as const, userId };
        await expect(verifyingRepo().commitEmailVerification(commit)).resolves.toEqual({
          ok: false,
          reason: "update_failed"
        });
        expect((await stateOf(userId)).status).toBe("pending_email_verification");

        await pool.query(`DROP TRIGGER block_verify ON ${schema}.${accountSecurityTable}`);
        await expect(verifyingRepo().commitEmailVerification(commit)).resolves.toMatchObject({
          ok: true
        });
      });

      it("verifies an account end to end through the public API", async () => {
        await createActionTokenTable({ purposeValues: verificationPurposes });
        await createAccountSecurityTable();

        const deliveries: EmailVerificationDelivery[] = [];
        let delivered!: () => void;
        const firstDelivery = new Promise<void>((resolve) => {
          delivered = resolve;
        });

        const auth = await createAuthManager({
          adapter: new PostgresAdapter(verificationConnectOptions),
          authTypes: ["credentials", "emailVerification"],
          accountSecurity: true,
          emailVerification: {
            deliver: (delivery) => {
              deliveries.push(delivery);
              delivered();
            },
            baseUrl: "https://app.example/verify",
            requireOnSignup: true,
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
          const userId = signup.success ? signup.data.user.id : "";
          expect((await stateOf(userId)).status).toBe("pending_email_verification");

          await firstDelivery;
          expect(new URL(deliveries[0].url as string).searchParams.get("token")).toBe(
            deliveries[0].token
          );

          const blocked = await auth.credentials.login("verifyme@example.com", password);
          expect(blocked.httpCode).toBe(403);

          const confirmed = await auth.emailVerification.confirm(deliveries[0].token);
          expect(confirmed).toMatchObject({
            success: true,
            data: { userId, alreadyVerified: false }
          });

          const login = await auth.credentials.login("verifyme@example.com", password);
          expect(login.success).toBe(true);

          const replay = await auth.emailVerification.confirm(deliveries[0].token);
          expect(replay.httpCode).toBe(400);

          // Already verified: a new request sends nothing.
          await auth.emailVerification.request("verifyme@example.com");
          await new Promise((resolve) => setTimeout(resolve, 100));
          expect(deliveries).toHaveLength(1);
        } finally {
          await auth.disconnectDB();
        }
      });
    });
  });
});
