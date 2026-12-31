// Jest assertions reference mocked repository methods without calling them, which is what
// this rule objects to. Nothing here relies on `this`.
/* eslint-disable @typescript-eslint/unbound-method */
import {
  EmailVerificationService,
  EmailVerificationServiceConfig,
  normalizeRedirectUrl
} from "./email-verification.service";
import {
  AccountSecurityRecord,
  AccountSecurityRepository,
  ActionToken,
  ActionTokenRepository,
  EmailVerificationCommitOutcome,
  SafeUser,
  UserRepository
} from "../repositories/contracts";
import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";
import { EmailVerificationDelivery } from "../core/types";

const SELECTOR = "0123456789abcdef";
const VERIFIER = "fedcba9876543210fedcba9876543210";
const TOKEN = `${SELECTOR}.${VERIFIER}`;
const EMAIL = "user@example.com";
const USER: SafeUser = { id: "7", email: EMAIL, username: "alice" };
const ALLOWED = "https://app.example/welcome";

const ACCEPTED = {
  success: true,
  data: null,
  message: "If an account needs verifying for this email, a verification message has been sent.",
  httpCode: 202
};

const INVALID_TOKEN = {
  success: false,
  data: undefined,
  message: "Invalid or expired verification token",
  httpCode: 400
};

async function flushBackground(): Promise<void> {
  await new Promise((resolve) => setImmediate(resolve));
  for (let i = 0; i < 8; i++) await Promise.resolve();
}

describe("normalizeRedirectUrl", () => {
  it("accepts absolute http and https URLs", () => {
    expect(normalizeRedirectUrl("https://app.example/welcome")).toBe("https://app.example/welcome");
    expect(normalizeRedirectUrl("http://localhost:3000/done")).toBe("http://localhost:3000/done");
  });

  it("normalises so equivalent spellings compare equal", () => {
    expect(normalizeRedirectUrl("HTTPS://APP.example")).toBe("https://app.example/");
  });

  it.each([
    ["a relative path", "/welcome"],
    ["a protocol-relative URL", "//evil.example/"],
    ["a javascript: URL", "javascript:alert(1)"],
    ["a data: URL", "data:text/html,hi"],
    ["a URL with credentials", "https://user:pass@app.example/"],
    ["an empty string", ""],
    ["a non-string", 42]
  ])("rejects %s", (_label, value) => {
    expect(normalizeRedirectUrl(value)).toBeNull();
  });
});

describe("EmailVerificationService", () => {
  let users: jest.Mocked<UserRepository>;
  let actionTokens: jest.Mocked<ActionTokenRepository>;
  let accountSecurity: jest.Mocked<AccountSecurityRepository>;
  let crypto: jest.Mocked<ICryptoAdapter>;
  let logger: jest.Mocked<IAuditLogger>;
  let deliver: jest.Mock<Promise<void>, [EmailVerificationDelivery]>;

  function storedToken(overrides: Partial<ActionToken> = {}): ActionToken {
    return {
      id: "t1",
      userId: USER.id,
      purpose: "email_verification",
      selector: SELECTOR,
      tokenHash: "stored-hash",
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      usedAt: null,
      createdAt: new Date(),
      ...overrides
    };
  }

  function accountState(overrides: Partial<AccountSecurityRecord> = {}): AccountSecurityRecord {
    return {
      userId: USER.id,
      status: "pending_email_verification",
      emailVerifiedAt: null,
      updatedAt: new Date(),
      ...overrides
    };
  }

  function build(config: Partial<EmailVerificationServiceConfig> = {}): EmailVerificationService {
    return new EmailVerificationService(users, actionTokens, accountSecurity, crypto, logger, {
      deliver,
      allowedRedirectUrls: [ALLOWED],
      ...config
    });
  }

  function auditedTypes(): string[] {
    return logger.audit.mock.calls.map((call) => call[0].type);
  }

  function auditedReasons(): unknown[] {
    return logger.audit.mock.calls.map((call) => call[0].metadata?.reason);
  }

  beforeEach(() => {
    users = {
      findById: jest.fn().mockResolvedValue(USER),
      findByEmail: jest.fn().mockResolvedValue(USER),
      findByUsername: jest.fn(),
      findWithPasswordByEmail: jest.fn(),
      findWithPasswordById: jest.fn(),
      create: jest.fn(),
      updatePassword: jest.fn()
    };

    actionTokens = {
      create: jest.fn(),
      createSuperseding: jest
        .fn()
        .mockImplementation((input: Partial<ActionToken>) => Promise.resolve(storedToken(input))),
      findBySelector: jest.fn().mockResolvedValue(storedToken()),
      consume: jest.fn(),
      invalidateByUserId: jest.fn(),
      commitRecovery: jest.fn(),
      commitEmailVerification: jest
        .fn<
          Promise<EmailVerificationCommitOutcome>,
          [Parameters<ActionTokenRepository["commitEmailVerification"]>[0]]
        >()
        .mockResolvedValue({
          ok: true,
          previousStatus: "pending_email_verification",
          alreadyVerified: false
        })
    };

    accountSecurity = {
      create: jest.fn(),
      findByUserId: jest.fn().mockResolvedValue(accountState())
    };

    crypto = {
      hashPassword: jest.fn(),
      verifyPassword: jest.fn(),
      generateToken: jest
        .fn()
        .mockImplementation((length?: number) => (length === 16 ? SELECTOR : VERIFIER)),
      hashToken: jest.fn().mockResolvedValue("stored-hash"),
      verifyToken: jest.fn().mockResolvedValue(true)
    };

    logger = { audit: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() };
    deliver = jest.fn<Promise<void>, [EmailVerificationDelivery]>().mockResolvedValue(undefined);
  });

  describe("request", () => {
    it("issues a purpose-bound token in the background and delivers it", async () => {
      const result = await build().request(EMAIL, { correlationId: "req-1" });

      expect(result).toEqual(ACCEPTED);
      expect(actionTokens.createSuperseding).not.toHaveBeenCalled();

      await flushBackground();

      expect(crypto.hashToken).toHaveBeenCalledWith(`email_verification:${VERIFIER}`);
      expect(actionTokens.createSuperseding).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: USER.id,
          purpose: "email_verification",
          selector: SELECTOR,
          tokenHash: "stored-hash"
        })
      );
      expect(JSON.stringify(actionTokens.createSuperseding.mock.calls[0][0])).not.toContain(
        VERIFIER
      );
      expect(deliver).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: USER.id,
          email: EMAIL,
          token: TOKEN,
          correlationId: "req-1"
        })
      );
      expect(auditedTypes()).toEqual(["EMAIL_VERIFICATION_REQUESTED"]);
    });

    it("expires the token after the default 60 minutes, counted from the request", async () => {
      const before = Date.now();
      await build().request(EMAIL);
      await flushBackground();

      const { expiresAt } = actionTokens.createSuperseding.mock.calls[0][0];
      expect(expiresAt.getTime() - before).toBeGreaterThanOrEqual(60 * 60 * 1000 - 50);
      expect(expiresAt.getTime() - before).toBeLessThanOrEqual(60 * 60 * 1000 + 50);
    });

    it("returns the same response for an unknown address and issues nothing", async () => {
      users.findByEmail.mockResolvedValueOnce(null);

      await expect(build().request("nobody@example.com")).resolves.toEqual(ACCEPTED);
      await flushBackground();

      expect(actionTokens.createSuperseding).not.toHaveBeenCalled();
      expect(deliver).not.toHaveBeenCalled();
      expect(auditedReasons()).toEqual(["User not found"]);
    });

    it("does comparable crypto work for an unknown address", async () => {
      users.findByEmail.mockResolvedValueOnce(null);
      await build().request("nobody@example.com");

      expect(crypto.hashToken).toHaveBeenCalledTimes(1);
    });

    it("waits at least the minimum duration", async () => {
      const startedAt = Date.now();
      await build().request(EMAIL);
      expect(Date.now() - startedAt).toBeGreaterThanOrEqual(290);
    });

    it("sends nothing to an address that is already verified", async () => {
      accountSecurity.findByUserId.mockResolvedValueOnce(
        accountState({ status: "active", emailVerifiedAt: new Date() })
      );

      await expect(build().request(EMAIL)).resolves.toEqual(ACCEPTED);
      await flushBackground();

      expect(actionTokens.createSuperseding).not.toHaveBeenCalled();
      expect(auditedReasons()).toEqual(["Email already verified"]);
    });

    it.each([
      ["a disabled account", accountState({ status: "disabled" })],
      ["an unprovisioned account", null]
    ])("sends nothing to %s", async (_label, state) => {
      accountSecurity.findByUserId.mockResolvedValueOnce(state);

      await expect(build().request(EMAIL)).resolves.toEqual(ACCEPTED);
      await flushBackground();

      expect(actionTokens.createSuperseding).not.toHaveBeenCalled();
      expect(auditedReasons()).toEqual(["Account status does not permit verification"]);
    });

    it("sends to an active account created before verification was enabled", async () => {
      accountSecurity.findByUserId.mockResolvedValueOnce(accountState({ status: "active" }));

      await build().request(EMAIL);
      await flushBackground();

      expect(deliver).toHaveBeenCalled();
    });

    it("reports a storage failure without delivering", async () => {
      actionTokens.createSuperseding.mockResolvedValueOnce(null);

      await expect(build().request(EMAIL)).resolves.toEqual(ACCEPTED);
      await flushBackground();

      expect(deliver).not.toHaveBeenCalled();
      expect(auditedReasons()).toEqual(["Verification token storage failed"]);
    });

    it("never logs the delivery callback's error, which may carry the token", async () => {
      deliver.mockRejectedValueOnce(new Error(`Queue rejected ${TOKEN}`));

      await build().request(EMAIL);
      await flushBackground();

      expect(JSON.stringify(logger.error.mock.calls)).not.toContain(VERIFIER);
      expect(JSON.stringify(logger.audit.mock.calls)).not.toContain(VERIFIER);
      expect(auditedReasons()).toContain("Verification delivery failed");
    });

    it("builds a url from baseUrl, keeping its existing parameters", async () => {
      await build({ baseUrl: "https://app.example/verify?lang=en#top" }).request(EMAIL);
      await flushBackground();

      const url = new URL(deliver.mock.calls[0][0].url as string);
      expect(url.searchParams.get("token")).toBe(TOKEN);
      expect(url.searchParams.get("lang")).toBe("en");
      expect(url.hash).toBe("#top");
    });

    describe("redirects", () => {
      it("accepts an allow-listed redirect and passes it on", async () => {
        await expect(
          build({ baseUrl: "https://app.example/verify" }).request(EMAIL, { redirectUrl: ALLOWED })
        ).resolves.toEqual(ACCEPTED);
        await flushBackground();

        const delivery = deliver.mock.calls[0][0];
        expect(delivery.redirectUrl).toBe(ALLOWED);
        expect(new URL(delivery.url as string).searchParams.get("redirect")).toBe(ALLOWED);
        expect(logger.audit.mock.calls[0][0].metadata).toEqual({ redirectRequested: true });
      });

      it("matches an equivalent spelling of an allow-listed redirect", async () => {
        await expect(
          build().request(EMAIL, { redirectUrl: "HTTPS://app.example/welcome" })
        ).resolves.toEqual(ACCEPTED);
      });

      it.each([
        ["a different host", "https://evil.example/welcome"],
        ["a different path", "https://app.example/admin"],
        ["an extra query", "https://app.example/welcome?next=/admin"],
        ["a relative path", "/welcome"],
        ["a javascript: URL", "javascript:alert(1)"]
      ])("rejects %s before any lookup", async (_label, redirectUrl) => {
        const result = await build().request(EMAIL, { redirectUrl });

        expect(result).toEqual({
          success: false,
          data: undefined,
          message: "Redirect URL is not allowed.",
          httpCode: 400
        });
        expect(users.findByEmail).not.toHaveBeenCalled();
        await flushBackground();
        expect(actionTokens.createSuperseding).not.toHaveBeenCalled();
        expect(auditedReasons()).toEqual(["Redirect URL not allowed"]);
      });

      it("rejects every redirect when no allow-list is configured", async () => {
        const result = await build({ allowedRedirectUrls: [] }).request(EMAIL, {
          redirectUrl: ALLOWED
        });

        expect(result.httpCode).toBe(400);
      });
    });
  });

  describe("issueForNewAccount", () => {
    it("issues and delivers after the caller has continued", async () => {
      build().issueForNewAccount(USER, "signup-1");

      expect(actionTokens.createSuperseding).not.toHaveBeenCalled();
      await flushBackground();

      expect(deliver).toHaveBeenCalledWith(
        expect.objectContaining({ userId: USER.id, token: TOKEN, correlationId: "signup-1" })
      );
    });
  });

  describe("confirm", () => {
    it("marks the account verified in one repository operation", async () => {
      const result = await build().confirm(TOKEN, { correlationId: "c-1" });

      expect(result).toEqual({
        success: true,
        data: { userId: USER.id, alreadyVerified: false },
        message: "Email address verified",
        httpCode: 200
      });
      expect(crypto.verifyToken).toHaveBeenCalledWith(
        `email_verification:${VERIFIER}`,
        "stored-hash"
      );
      expect(actionTokens.findBySelector).toHaveBeenCalledWith(SELECTOR, "email_verification");
      expect(actionTokens.commitEmailVerification).toHaveBeenCalledWith({
        selector: SELECTOR,
        purpose: "email_verification",
        userId: USER.id
      });
      expect(actionTokens.consume).not.toHaveBeenCalled();
      expect(logger.audit).toHaveBeenCalledWith({
        type: "EMAIL_VERIFIED",
        userId: USER.id,
        metadata: { previousStatus: "pending_email_verification", alreadyVerified: false },
        correlationId: "c-1"
      });
    });

    it("issues no session or token: the result carries only the user id", async () => {
      const result = await build().confirm(TOKEN);

      expect(Object.keys(result.data ?? {}).sort()).toEqual(["alreadyVerified", "userId"]);
    });

    it("keeps the token out of every audit event and diagnostic", async () => {
      await build().confirm(TOKEN);
      actionTokens.findBySelector.mockResolvedValueOnce(null);
      await build().confirm(TOKEN);

      expect(JSON.stringify(logger.audit.mock.calls)).not.toContain(VERIFIER);
      expect(JSON.stringify(logger.error.mock.calls)).not.toContain(VERIFIER);
    });

    describe("rejects every unusable token with one response", () => {
      it.each([
        ["an empty token", "", undefined],
        ["a token with no separator", "abcdef", undefined],
        ["an unknown selector", TOKEN, null],
        ["a used token", TOKEN, { usedAt: new Date() }],
        ["an expired token", TOKEN, { expiresAt: new Date(Date.now() - 1000) }]
      ])("%s", async (_label, token, stored) => {
        if (stored === null) actionTokens.findBySelector.mockResolvedValueOnce(null);
        else if (stored) actionTokens.findBySelector.mockResolvedValueOnce(storedToken(stored));

        await expect(build().confirm(token)).resolves.toEqual(INVALID_TOKEN);
        expect(actionTokens.commitEmailVerification).not.toHaveBeenCalled();
      });

      it("a verifier that does not match", async () => {
        crypto.verifyToken.mockResolvedValueOnce(false);

        await expect(build().confirm(TOKEN)).resolves.toEqual(INVALID_TOKEN);
        expect(actionTokens.commitEmailVerification).not.toHaveBeenCalled();
      });

      it("a token spent by a concurrent confirmation", async () => {
        actionTokens.commitEmailVerification.mockResolvedValueOnce({
          ok: false,
          reason: "already_used"
        });

        await expect(build().confirm(TOKEN)).resolves.toEqual(INVALID_TOKEN);
      });

      it("an account whose status may not be verified", async () => {
        actionTokens.commitEmailVerification.mockResolvedValueOnce({
          ok: false,
          reason: "not_permitted"
        });

        await expect(build().confirm(TOKEN)).resolves.toEqual(INVALID_TOKEN);
        expect(auditedReasons()).toEqual(["Account status does not permit verification"]);
      });
    });

    it("lets exactly one of two concurrent confirmations succeed", async () => {
      let spent = false;
      actionTokens.commitEmailVerification.mockImplementation(() => {
        if (spent) return Promise.resolve({ ok: false, reason: "already_used" });
        spent = true;
        return Promise.resolve({
          ok: true,
          previousStatus: "pending_email_verification",
          alreadyVerified: false
        });
      });

      const service = build();
      const results = await Promise.all([service.confirm(TOKEN), service.confirm(TOKEN)]);

      expect(results.filter((result) => result.success)).toHaveLength(1);
      expect(results.filter((result) => result.httpCode === 400)).toHaveLength(1);
    });

    it("reports a failed account-state write as a server error", async () => {
      actionTokens.commitEmailVerification.mockResolvedValueOnce({
        ok: false,
        reason: "update_failed"
      });

      await expect(build().confirm(TOKEN)).resolves.toEqual({
        success: false,
        data: undefined,
        message: "Failed to verify email address",
        httpCode: 500
      });
      expect(auditedTypes()).toEqual(["EMAIL_VERIFICATION_FAILURE"]);
    });

    it("does not echo internal error text to the caller", async () => {
      actionTokens.findBySelector.mockRejectedValueOnce(new Error("connection to 10.0.0.5 lost"));

      const result = await build().confirm(TOKEN);

      expect(result.httpCode).toBe(500);
      expect(result.message).not.toContain("10.0.0.5");
    });

    it("reports an account that was already verified", async () => {
      actionTokens.commitEmailVerification.mockResolvedValueOnce({
        ok: true,
        previousStatus: "active",
        alreadyVerified: true
      });

      await expect(build().confirm(TOKEN)).resolves.toMatchObject({
        success: true,
        data: { alreadyVerified: true }
      });
    });
  });
});
