import { Pool, PoolClient } from "pg";
import { PostgresActionTokenRepository } from "./action.token.repo";

describe("PostgresActionTokenRepository", () => {
  const query = jest.fn<Promise<unknown>, [string, unknown[]]>();
  const clientQuery = jest.fn<Promise<unknown>, [string, (unknown[] | undefined)?]>();
  const clientRelease = jest.fn();
  const mockClient = { query: clientQuery, release: clientRelease } as unknown as PoolClient;
  const connect = jest.fn<Promise<PoolClient>, []>().mockResolvedValue(mockClient);
  const pool = { query, connect } as unknown as Pool;

  const repo = new PostgresActionTokenRepository("auth", "action_tokens", pool, "auth", "users");

  const expiresAt = new Date("2026-01-01T00:15:00Z");
  const createdAt = new Date("2026-01-01T00:00:00Z");

  const input = {
    userId: "42",
    purpose: "password_recovery" as const,
    selector: "sel",
    tokenHash: "hash",
    expiresAt
  };

  const row = {
    id: 7,
    user_id: 42,
    purpose: "password_recovery",
    selector: "sel",
    token_hash: "hash",
    expires_at: expiresAt,
    used_at: null,
    created_at: createdAt
  };

  beforeEach(() => {
    jest.clearAllMocks();
    connect.mockResolvedValue(mockClient);
  });

  describe("create", () => {
    it("returns the stored token with string ids", async () => {
      query.mockResolvedValue({ rows: [row] });

      await expect(repo.create(input)).resolves.toEqual({
        id: "7",
        userId: "42",
        purpose: "password_recovery",
        selector: "sel",
        tokenHash: "hash",
        expiresAt,
        usedAt: null,
        createdAt
      });
    });

    it("writes to the configured schema and table", async () => {
      query.mockResolvedValue({ rows: [row] });

      await repo.create(input);

      const [sql, params] = query.mock.calls[0];
      expect(sql).toContain('"auth"."action_tokens"');
      expect(params).toEqual(["42", "password_recovery", "sel", "hash", expiresAt]);
    });

    it("rejects when the insert returns no row", async () => {
      query.mockResolvedValue({ rows: [] });

      await expect(repo.create(input)).rejects.toThrow("Insert returned no action token");
    });
  });

  describe("findBySelector", () => {
    it("filters on selector and purpose together", async () => {
      query.mockResolvedValue({ rows: [row] });

      await repo.findBySelector("sel", "password_recovery");

      const [sql, params] = query.mock.calls[0];
      expect(sql).toMatch(/selector = \$1 AND purpose = \$2/);
      expect(params).toEqual(["sel", "password_recovery"]);
    });

    it("returns null when no row matches", async () => {
      query.mockResolvedValue({ rows: [] });

      await expect(repo.findBySelector("sel", "password_recovery")).resolves.toBeNull();
    });
  });

  describe("consume", () => {
    // The conditions live in the UPDATE itself, so the database decides the race.
    it("conditions the write on purpose, unused and unexpired by the database clock", async () => {
      query.mockResolvedValue({ rowCount: 1 });

      await repo.consume("sel", "password_recovery");

      const [sql, params] = query.mock.calls[0];
      expect(sql).toMatch(/purpose = \$2/);
      expect(sql).toMatch(/used_at IS NULL/);
      expect(sql).toMatch(/expires_at > NOW\(\)/);
      expect(params).toEqual(["sel", "password_recovery"]);
    });

    it("reports true only when this call updated the row", async () => {
      query.mockResolvedValueOnce({ rowCount: 1 }).mockResolvedValueOnce({ rowCount: 0 });

      await expect(repo.consume("sel", "password_recovery")).resolves.toBe(true);
      await expect(repo.consume("sel", "password_recovery")).resolves.toBe(false);
    });

    it("treats a missing rowCount as not consumed", async () => {
      query.mockResolvedValue({ rowCount: null });

      await expect(repo.consume("sel", "password_recovery")).resolves.toBe(false);
    });
  });

  describe("invalidateByUserId", () => {
    it("marks only this user's unused tokens of the given purpose", async () => {
      query.mockResolvedValue({ rowCount: 2 });

      await expect(repo.invalidateByUserId("42", "password_recovery")).resolves.toBe(true);

      const [sql, params] = query.mock.calls[0];
      expect(sql).toMatch(/user_id = \$1 AND purpose = \$2 AND used_at IS NULL/);
      expect(params).toEqual(["42", "password_recovery"]);
    });

    // Zero rows is success: there was simply nothing outstanding.
    it("reports success when there was nothing to invalidate", async () => {
      query.mockResolvedValue({ rowCount: 0 });

      await expect(repo.invalidateByUserId("42", "password_recovery")).resolves.toBe(true);
    });

    it("reports false when the write fails", async () => {
      query.mockRejectedValue(new Error("connection terminated"));

      await expect(repo.invalidateByUserId("42", "password_recovery")).resolves.toBe(false);
    });
  });

  describe("createSuperseding", () => {
    it("wraps invalidate and insert in a transaction", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // UPDATE (invalidate)
        .mockResolvedValueOnce({ rows: [row] }) // INSERT
        .mockResolvedValueOnce(undefined); // COMMIT

      await repo.createSuperseding(input);

      const sqls = clientQuery.mock.calls.map(([sql]) => sql.replace(/\s+/g, " ").trim());
      expect(sqls[0]).toBe("BEGIN");
      expect(sqls[1]).toMatch(/pg_advisory_xact_lock/);
      expect(sqls[2]).toMatch(/UPDATE .+ SET used_at = NOW/);
      expect(sqls[3]).toMatch(/INSERT INTO/);
      expect(sqls[4]).toBe("COMMIT");
      expect(clientRelease).toHaveBeenCalled();
    });

    it("returns the inserted token", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // UPDATE
        .mockResolvedValueOnce({ rows: [row] }) // INSERT
        .mockResolvedValueOnce(undefined); // COMMIT

      const result = await repo.createSuperseding(input);

      expect(result).toEqual(expect.objectContaining({ selector: "sel", tokenHash: "hash" }));
    });

    it("rolls back and returns null when the insert fails", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 0 }) // UPDATE
        .mockRejectedValueOnce(new Error("unique violation")); // INSERT throws

      const result = await repo.createSuperseding(input);

      expect(result).toBeNull();
      const calls = clientQuery.mock.calls.map(([sql]) => sql.trim());
      expect(calls).toContain("ROLLBACK");
      expect(clientRelease).toHaveBeenCalled();
    });

    it("rolls back and returns null when the connection fails", async () => {
      connect.mockRejectedValueOnce(new Error("pool exhausted"));

      const result = await repo.createSuperseding(input);

      expect(result).toBeNull();
    });
  });

  describe("commitRecovery", () => {
    const repoWithMagicLinks = new PostgresActionTokenRepository(
      "auth",
      "action_tokens",
      pool,
      "auth",
      "users",
      "auth",
      "magic_links"
    );

    const commitInput = {
      selector: "sel",
      purpose: "password_recovery" as const,
      userId: "42",
      passwordHash: "new-hash"
    };

    function sqls(): string[] {
      return clientQuery.mock.calls.map(([sql]) => sql.replace(/\s+/g, " ").trim());
    }

    it("runs every write inside one locked transaction", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce({ rowCount: 1 }) // password
        .mockResolvedValueOnce(undefined) // magic-link issue lock
        .mockResolvedValueOnce({ rowCount: 2 }) // magic links
        .mockResolvedValueOnce(undefined); // COMMIT

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: true,
        magicLinksInvalidated: true
      });

      const statements = sqls();
      expect(statements[0]).toBe("BEGIN");
      expect(statements[1]).toMatch(/pg_advisory_xact_lock/);
      expect(statements[2]).toMatch(/WHERE selector = \$1 .* expires_at > NOW\(\)/);
      expect(statements[3]).toMatch(/WHERE user_id = \$1 AND purpose = \$2 AND used_at IS NULL/);
      expect(statements[4]).toMatch(/"auth"\."users" SET password = \$1/);
      expect(statements[5]).toMatch(/pg_advisory_xact_lock/);
      expect(clientQuery.mock.calls[5][1]).toEqual(["42", "owlauth:magic_link_issue"]);
      expect(statements[6]).toMatch(/"auth"\."magic_links"/);
      expect(statements[7]).toBe("COMMIT");
      expect(clientRelease).toHaveBeenCalled();
    });

    it("reports no revoked links when no magic-link table is configured", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce({ rowCount: 1 }) // password
        .mockResolvedValueOnce(undefined); // COMMIT

      await expect(repo.commitRecovery(commitInput)).resolves.toEqual({
        ok: true,
        magicLinksInvalidated: false
      });
      expect(sqls().some((sql) => sql.includes("magic_links"))).toBe(false);
    });

    it("rolls back and reports already_used when the token cannot be consumed", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 0 }); // consume

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "already_used"
      });
      expect(sqls()).toContain("ROLLBACK");
      expect(sqls().some((sql) => sql.includes("SET password"))).toBe(false);
    });

    it("rolls back the consume when the account row is missing", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce({ rowCount: 0 }); // password

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
      expect(sqls()).toContain("ROLLBACK");
      expect(sqls()).not.toContain("COMMIT");
    });

    it("rolls back the password write when magic-link revocation fails", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce({ rowCount: 1 }) // password
        .mockResolvedValueOnce(undefined) // magic-link issue lock
        .mockRejectedValueOnce(new Error("relation magic_links does not exist"));

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "revocation_failed"
      });
      expect(sqls()).toContain("ROLLBACK");
      expect(sqls()).not.toContain("COMMIT");
      expect(clientRelease).toHaveBeenCalled();
    });

    it("reports a failed COMMIT as a server error, not a revocation failure", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce({ rowCount: 1 }) // password
        .mockResolvedValueOnce(undefined) // magic-link issue lock
        .mockResolvedValueOnce({ rowCount: 1 }) // magic links
        .mockRejectedValueOnce(new Error("connection terminated")); // COMMIT

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
    });

    // A failure before the consume says nothing about the token, so it must not be reported
    // as spent: that would answer a valid token with the invalid-token response.
    it("reports a failure to take the lock as a server error, not a spent token", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockRejectedValueOnce(new Error("lock timeout"));

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
    });

    it("reports a server error when no connection is available", async () => {
      connect.mockRejectedValueOnce(new Error("pool exhausted"));

      await expect(repoWithMagicLinks.commitRecovery(commitInput)).resolves.toEqual({
        ok: false,
        reason: "password_update_failed"
      });
    });
  });

  describe("commitEmailVerification", () => {
    const verifyingRepo = new PostgresActionTokenRepository(
      "auth",
      "action_tokens",
      pool,
      "auth",
      "users",
      undefined,
      undefined,
      "auth",
      "account_security"
    );

    const commitInput = {
      selector: "sel",
      purpose: "email_verification" as const,
      userId: "42"
    };

    function sqls(): string[] {
      return clientQuery.mock.calls.map(([sql]) => sql.replace(/\s+/g, " ").trim());
    }

    function arrange(state: { status: string; email_verified_at: Date | null } | null): void {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // pg_advisory_xact_lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rows: state ? [state] : [] }) // SELECT ... FOR UPDATE
        .mockResolvedValueOnce({ rowCount: 1 }) // mark verified
        .mockResolvedValueOnce({ rowCount: 0 }) // retire other tokens
        .mockResolvedValueOnce(undefined); // COMMIT
    }

    it("runs every write inside one locked transaction", async () => {
      arrange({ status: "pending_email_verification", email_verified_at: null });

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: true,
        previousStatus: "pending_email_verification",
        alreadyVerified: false
      });

      const statements = sqls();
      expect(statements[0]).toBe("BEGIN");
      expect(statements[1]).toMatch(/pg_advisory_xact_lock/);
      expect(clientQuery.mock.calls[1][1]).toEqual(["42", "email_verification"]);
      // The token is bound to the user it was issued for.
      expect(statements[2]).toMatch(/WHERE selector = \$1 AND purpose = \$2 AND user_id = \$3/);
      expect(statements[3]).toMatch(/"auth"\."account_security" WHERE user_id = \$1 FOR UPDATE/);
      expect(statements[4]).toMatch(
        /SET status = 'active', email_verified_at = COALESCE\(email_verified_at, NOW\(\)\)/
      );
      expect(statements[5]).toMatch(/WHERE user_id = \$1 AND purpose = \$2 AND used_at IS NULL/);
      expect(statements[6]).toBe("COMMIT");
      expect(clientRelease).toHaveBeenCalled();
    });

    it("reports an account that was already verified", async () => {
      arrange({ status: "active", email_verified_at: new Date() });

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: true,
        previousStatus: "active",
        alreadyVerified: true
      });
    });

    it.each([
      ["a disabled account", { status: "disabled", email_verified_at: null }],
      ["an account with no state record", null]
    ])("rolls back for %s", async (_label, state) => {
      clientQuery
        .mockResolvedValueOnce(undefined) // BEGIN
        .mockResolvedValueOnce(undefined) // lock
        .mockResolvedValueOnce({ rowCount: 1 }) // consume
        .mockResolvedValueOnce({ rows: state ? [state] : [] }); // SELECT

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "not_permitted"
      });
      expect(sqls()).toContain("ROLLBACK");
      expect(sqls()).not.toContain("COMMIT");
      expect(sqls().some((sql) => sql.includes("SET status"))).toBe(false);
    });

    it("reports a spent token as already_used", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce({ rowCount: 0 });

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "already_used"
      });
      expect(sqls()).toContain("ROLLBACK");
    });

    it("rolls back the consume when the account write fails", async () => {
      clientQuery
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce({ rowCount: 1 })
        .mockResolvedValueOnce({
          rows: [{ status: "pending_email_verification", email_verified_at: null }]
        })
        .mockRejectedValueOnce(new Error("connection terminated"));

      await expect(verifyingRepo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "update_failed"
      });
      expect(sqls()).toContain("ROLLBACK");
      expect(sqls()).not.toContain("COMMIT");
    });

    it("fails without touching anything when no account security table was configured", async () => {
      await expect(repo.commitEmailVerification(commitInput)).resolves.toEqual({
        ok: false,
        reason: "update_failed"
      });
      expect(connect).not.toHaveBeenCalled();
    });
  });
});
