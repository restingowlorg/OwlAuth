import { MagicLinkService } from "./magic-link.service";
import {
  UserRepository,
  MagicLinkRepository,
  MagicLinkToken,
  AccountSecurityRepository,
  AccountSecurityRecord,
  AccountStatus,
  User
} from "../repositories/contracts";
import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";

describe("MagicLinkService", () => {
  let service: MagicLinkService;
  let mockUserRepo: jest.Mocked<UserRepository>;
  let mockMagicLinkRepo: jest.Mocked<MagicLinkRepository>;
  let mockCrypto: jest.Mocked<ICryptoAdapter>;
  let mockLogger: jest.Mocked<IAuditLogger>;

  beforeEach(() => {
    mockUserRepo = {
      findById: jest.fn(),
      findByEmail: jest.fn(),
      findByUsername: jest.fn(),
      findWithPasswordByEmail: jest.fn(),
      findWithPasswordById: jest.fn(),
      create: jest.fn(),
      updatePassword: jest.fn()
    };

    mockMagicLinkRepo = {
      create: jest.fn(),
      findByLookupKey: jest.fn(),
      consume: jest.fn(),
      invalidateByUserId: jest.fn(),
      deleteByUserId: jest.fn()
    };

    mockCrypto = {
      hashPassword: jest.fn(),
      verifyPassword: jest.fn(),
      generateToken: jest.fn(),
      hashToken: jest.fn(),
      verifyToken: jest.fn()
    };

    mockLogger = {
      audit: jest.fn(),
      info: jest.fn(),
      warn: jest.fn(),
      error: jest.fn()
    };

    service = new MagicLinkService(mockUserRepo, mockMagicLinkRepo, mockCrypto, mockLogger);
  });

  describe("request", () => {
    const email = "test@example.com";

    it("should successfully request a magic link", async () => {
      mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
      mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(true);
      mockCrypto.generateToken.mockReturnValue("raw_token");
      (mockCrypto.hashToken as jest.Mock).mockResolvedValue("hashed_token");
      mockMagicLinkRepo.create.mockResolvedValue({
        id: "1",
        lookupKey: "raw_token_prefix"
      } as unknown as MagicLinkToken);

      const result = await service.request(email);

      expect(result.success).toBe(true);
      if (result.success && result.data) {
        expect(result.data).toBe("raw_token");
      }
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_REQUESTED" })
      );
    });

    it("should return a neutral 200 response when user not found (anti-enumeration)", async () => {
      mockUserRepo.findByEmail.mockResolvedValue(null);
      mockCrypto.generateToken.mockReturnValue("pseudo_token");
      mockCrypto.hashToken.mockResolvedValue("pseudo_hash");

      const result = await service.request(email);
      expect(result.success).toBe(true);
      expect(result.httpCode).toBe(200);
      if (result.success) {
        expect(result.data).toBe("");
        expect(result.message).toBe("If this email is registered, a magic link has been sent.");
      }

      // Unknown-account path should still perform comparable crypto work.
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockCrypto.generateToken).toHaveBeenCalledTimes(1);
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockCrypto.hashToken).toHaveBeenCalledWith("pseudo_token");
    });

    it("should enforce a minimum response time for unknown users", async () => {
      mockUserRepo.findByEmail.mockResolvedValue(null);
      mockCrypto.generateToken.mockReturnValue("pseudo_token");
      mockCrypto.hashToken.mockResolvedValue("pseudo_hash");

      const startedAt = Date.now();
      const promise = service.request(email);
      const result = await promise;
      const elapsed = Date.now() - startedAt;

      expect(result.success).toBe(true);
      expect(elapsed).toBeGreaterThanOrEqual(250);
    });

    it("should fail if invalidation fails", async () => {
      mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
      mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(false);
      const result = await service.request(email);
      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(500);
    });

    it("should fail if creation fails", async () => {
      mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
      mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(true);
      mockCrypto.generateToken.mockReturnValue("t");
      (mockCrypto.hashToken as jest.Mock).mockResolvedValue("ht");
      (mockMagicLinkRepo.create as jest.Mock).mockResolvedValue(null);
      const result = await service.request(email);
      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(500);
    });

    it("should propagate correlationId to auditLogger and error logs during request", async () => {
      const correlationId = "magic-req-id";
      mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
      mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(true);
      mockCrypto.generateToken.mockReturnValue("t");
      (mockCrypto.hashToken as jest.Mock).mockResolvedValue("ht");
      mockMagicLinkRepo.create.mockResolvedValue({ id: "l" } as unknown as MagicLinkToken);

      // 1. Audit log on success
      await service.request(email, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_REQUESTED", correlationId })
      );

      // 2. Error log on exception
      const error = new Error("DB Error");
      mockUserRepo.findByEmail.mockRejectedValue(error);
      await service.request(email, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.error).toHaveBeenCalledWith(
        "Magic link request exception",
        error,
        { email },
        correlationId
      );
    });

    it("should return a full URL when magicLinkBaseUrl is configured", async () => {
      const serviceWithUrl = new MagicLinkService(
        mockUserRepo,
        mockMagicLinkRepo,
        mockCrypto,
        mockLogger,
        "https://example.com/auth/verify"
      );

      mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
      mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(true);
      mockCrypto.generateToken.mockReturnValue("raw_token");
      (mockCrypto.hashToken as jest.Mock).mockResolvedValue("hashed_token");
      mockMagicLinkRepo.create.mockResolvedValue({ id: "link1" } as unknown as MagicLinkToken);

      const result = await serviceWithUrl.request(email);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data).toBe("https://example.com/auth/verify?token=raw_token");
      }
    });
  });

  describe("verify", () => {
    it("should successfully verify a token", async () => {
      const token = "raw_token_prefix_extended";
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "1",
        lookupKey: "raw_token_prefix",
        tokenHash: "hashed_token",
        expiresAt: new Date(Date.now() + 3600000),
        usedAt: null
      } as unknown as MagicLinkToken);
      mockCrypto.verifyToken.mockResolvedValue(true);

      const result = await service.verify(token);
      expect(result.success).toBe(true);
      if (result.success && result.data) {
        expect(result.data.userId).toBe("1");
      }
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_VERIFIED" })
      );
    });

    it("should fail if token is malformed", async () => {
      const result = await service.verify("short");
      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(400);
    });

    it("should fail if record not found", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue(null);
      const result = await service.verify("raw_token_prefix_extended");
      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(401);
    });

    it("should fail if token expired", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        expiresAt: new Date(Date.now() - 1000),
        usedAt: null
      } as unknown as MagicLinkToken);
      const result = await service.verify("raw_token_prefix_extended");
      expect(result.success).toBe(false);
      expect(result.message).toContain("expired");
    });

    it("should fail if token already used", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        expiresAt: new Date(Date.now() + 1000),
        usedAt: new Date()
      } as unknown as MagicLinkToken);
      const result = await service.verify("raw_token_prefix_extended");
      expect(result.success).toBe(false);
      expect(result.message).toContain("expired"); // Service message is same for both
    });

    it("should propagate correlationId to auditLogger and error logs during verification", async () => {
      const token = "raw_token_prefix_extended";
      const correlationId = "magic-verify-id";

      // 1. Audit log on failure
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue(null);
      await service.verify(token, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_FAILURE", correlationId })
      );

      // 2. Error log on exception
      const error = new Error("DB Error");
      mockMagicLinkRepo.findByLookupKey.mockRejectedValue(error);
      await service.verify(token, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.error).toHaveBeenCalledWith(
        "Magic link verify exception",
        error,
        undefined,
        correlationId
      );
    });

    it("should fail with 401 when token hash does not match", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "1",
        lookupKey: "raw_token_prefix",
        tokenHash: "hashed_token",
        expiresAt: new Date(Date.now() + 3600000),
        usedAt: null
      } as unknown as MagicLinkToken);
      mockCrypto.verifyToken.mockResolvedValue(false);

      const result = await service.verify("raw_token_prefix_extended");

      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(401);
    });
  });

  describe("consume", () => {
    const token = "raw_token_prefix_extended";

    it("should successfully consume a token", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "123",
        lookupKey: "raw_token_prefix",
        tokenHash: "ht",
        expiresAt: new Date(Date.now() + 1000),
        usedAt: null
      } as unknown as MagicLinkToken);
      mockCrypto.verifyToken.mockResolvedValue(true);
      mockMagicLinkRepo.consume.mockResolvedValue(true);

      const result = await service.consume(token);
      expect(result.success).toBe(true);
      if (result.success && result.data) {
        expect(result.data.userId).toBe("123");
      }
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockMagicLinkRepo.consume).toHaveBeenCalledWith("raw_token_prefix");
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_CONSUMED" })
      );
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "LOGIN_SUCCESS", metadata: { method: "magic-link" } })
      );
    });

    it("should fail if verification fails", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue(null);
      const result = await service.consume(token);
      expect(result.success).toBe(false);
    });

    it("should fail if consume fails", async () => {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "123",
        lookupKey: "raw_token_prefix",
        expiresAt: new Date(Date.now() + 1000),
        usedAt: null
      } as unknown as MagicLinkToken);
      mockCrypto.verifyToken.mockResolvedValue(true);
      mockMagicLinkRepo.consume.mockResolvedValue(false);

      const result = await service.consume(token);
      expect(result.success).toBe(false);
      expect(result.httpCode).toBe(401);
    });

    it("should propagate correlationId to auditLogger and error logs during consumption", async () => {
      const token = "raw_token_prefix_extended";
      const correlationId = "magic-consume-id";

      // 1. Audit log on failure
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue(null);
      await service.consume(token, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.audit).toHaveBeenCalledWith(
        expect.objectContaining({ type: "MAGIC_LINK_FAILURE", correlationId })
      );

      // 2. Error log on exception (test consume's own catch block)
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "123",
        lookupKey: "raw_token_prefix",
        tokenHash: "ht",
        expiresAt: new Date(Date.now() + 1000),
        usedAt: null
      } as unknown as MagicLinkToken);
      mockCrypto.verifyToken.mockResolvedValue(true);
      const error = new Error("DB Error on Consume");
      mockMagicLinkRepo.consume.mockRejectedValue(error);

      await service.consume(token, { correlationId });
      // eslint-disable-next-line @typescript-eslint/unbound-method
      expect(mockLogger.error).toHaveBeenCalledWith(
        "Magic link consume exception",
        error,
        undefined,
        correlationId
      );
    });
  });

  describe("account identity state", () => {
    const email = "test@example.com";
    const token = "a".repeat(64);
    const lookupKey = token.substring(0, 16);

    let mockAccountSecurityRepo: jest.Mocked<AccountSecurityRepository>;
    let accountService: MagicLinkService;

    beforeEach(() => {
      mockAccountSecurityRepo = {
        create: jest.fn(),
        findByUserId: jest.fn()
      };

      accountService = new MagicLinkService(
        mockUserRepo,
        mockMagicLinkRepo,
        mockCrypto,
        mockLogger,
        undefined,
        mockAccountSecurityRepo
      );
    });

    function buildRecord(status: AccountStatus): AccountSecurityRecord {
      return { userId: "1", status, emailVerifiedAt: null, updatedAt: new Date() };
    }

    function arrangeValidToken(): void {
      mockMagicLinkRepo.findByLookupKey.mockResolvedValue({
        id: "1",
        userId: "1",
        lookupKey,
        tokenHash: "hashed_token",
        expiresAt: new Date(Date.now() + 60_000),
        usedAt: null,
        createdAt: new Date()
      });
      (mockCrypto.verifyToken as jest.Mock).mockResolvedValue(true);
    }

    describe("when magic links require a verified email", () => {
      let policyService: MagicLinkService;

      beforeEach(() => {
        policyService = new MagicLinkService(
          mockUserRepo,
          mockMagicLinkRepo,
          mockCrypto,
          mockLogger,
          undefined,
          mockAccountSecurityRepo,
          true
        );
      });

      it("mints no link for an unverified address, with the neutral response", async () => {
        mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(
          buildRecord("pending_email_verification")
        );

        const result = await policyService.request(email);

        expect(result).toMatchObject({ success: true, httpCode: 200, data: "" });
        /* eslint-disable @typescript-eslint/unbound-method */
        expect(mockMagicLinkRepo.create).not.toHaveBeenCalled();
        expect(mockLogger.audit).toHaveBeenCalledWith(
          expect.objectContaining({
            type: "MAGIC_LINK_FAILURE",
            metadata: { reason: "Email not verified" }
          })
        );
        /* eslint-enable @typescript-eslint/unbound-method */
      });

      it("refuses to consume an outstanding link for an unverified address", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("active"));

        const result = await policyService.consume(token);

        expect(result.httpCode).toBe(401);
        expect(result.message).toBe("Invalid or expired magic link");
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockMagicLinkRepo.consume).not.toHaveBeenCalled();
      });

      it("refuses to verify an outstanding link for an unverified address", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("active"));

        const result = await policyService.verify(token);

        expect(result.httpCode).toBe(401);
      });

      it("consumes a link for a verified address", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue({
          ...buildRecord("active"),
          emailVerifiedAt: new Date()
        });
        mockMagicLinkRepo.consume.mockResolvedValue(true);

        const result = await policyService.consume(token);

        expect(result.success).toBe(true);
      });
    });

    describe("request", () => {
      it("mints no token for a disabled account but returns the neutral response", async () => {
        mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("disabled"));

        const result = await accountService.request(email);

        // Identical to the unknown-email response, so the account is not revealed.
        expect(result.success).toBe(true);
        expect(result.httpCode).toBe(200);
        expect(result.data).toBe("");
        expect(result.message).toBe("If this email is registered, a magic link has been sent.");
        /* eslint-disable @typescript-eslint/unbound-method */
        expect(mockMagicLinkRepo.create).not.toHaveBeenCalled();
        expect(mockLogger.audit).toHaveBeenCalledWith(
          expect.objectContaining({
            type: "MAGIC_LINK_FAILURE",
            metadata: { reason: "Account status does not permit authentication" }
          })
        );
        /* eslint-enable @typescript-eslint/unbound-method */
      });

      it("mints no token for an unrecognised status", async () => {
        mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(
          buildRecord("disable" as AccountStatus)
        );

        const result = await accountService.request(email);

        expect(result.success).toBe(true);
        expect(result.data).toBe("");
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockMagicLinkRepo.create).not.toHaveBeenCalled();
      });

      it("issues a token for an active account", async () => {
        mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("active"));
        mockMagicLinkRepo.invalidateByUserId.mockResolvedValue(true);
        mockCrypto.generateToken.mockReturnValue("raw_token");
        (mockCrypto.hashToken as jest.Mock).mockResolvedValue("hashed_token");
        mockMagicLinkRepo.create.mockResolvedValue({ id: "1" } as unknown as MagicLinkToken);

        const result = await accountService.request(email);

        expect(result.success).toBe(true);
        expect(result.data).toBe("raw_token");
      });
    });

    describe("verify", () => {
      it("rejects a disabled account with the generic response", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("disabled"));

        const result = await accountService.verify(token);

        expect(result.success).toBe(false);
        expect(result.httpCode).toBe(401);
        expect(result.message).toBe("Invalid or expired magic link");
      });

      it("accepts an active account", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("active"));

        const result = await accountService.verify(token);

        expect(result.success).toBe(true);
        expect(result.data?.isValid).toBe(true);
      });

      it("rejects an unrecognised status", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(
          buildRecord("disable" as AccountStatus)
        );

        const result = await accountService.verify(token);

        expect(result.success).toBe(false);
        expect(result.httpCode).toBe(401);
        expect(result.message).toBe("Invalid or expired magic link");
      });
    });

    describe("consume", () => {
      it("rejects a disabled account without consuming the token", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(buildRecord("disabled"));

        const result = await accountService.consume(token);

        expect(result.success).toBe(false);
        expect(result.httpCode).toBe(401);
        expect(result.message).toBe("Invalid or expired magic link");
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockMagicLinkRepo.consume).not.toHaveBeenCalled();
      });

      it("consumes the token for an account awaiting email verification", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(
          buildRecord("pending_email_verification")
        );
        mockMagicLinkRepo.consume.mockResolvedValue(true);

        const result = await accountService.consume(token);

        expect(result.success).toBe(true);
        expect(result.data?.userId).toBe("1");
      });

      // A magic link is an authentication credential, so it needs the same durable state
      // record a password login does. No record means the account was never provisioned.
      it("rejects a user that has no record without consuming the token", async () => {
        arrangeValidToken();
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(null);

        const result = await accountService.consume(token);

        expect(result.success).toBe(false);
        expect(result.httpCode).toBe(401);
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockMagicLinkRepo.consume).not.toHaveBeenCalled();
      });

      it("mints no token for a user that has no record", async () => {
        mockUserRepo.findByEmail.mockResolvedValue({ id: "1", email } as unknown as User);
        mockAccountSecurityRepo.findByUserId.mockResolvedValue(null);

        const result = await accountService.request(email);

        expect(result.success).toBe(true);
        expect(result.data).toBe("");
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockMagicLinkRepo.create).not.toHaveBeenCalled();
      });

      // Matching only "disabled" would let each of these consume a magic link.
      it.each([["disable"], ["DISABLED"], ["banned"], [""]])(
        "rejects an unrecognised status %p without consuming the token",
        async (status) => {
          arrangeValidToken();
          mockAccountSecurityRepo.findByUserId.mockResolvedValue(
            buildRecord(status as AccountStatus)
          );

          const result = await accountService.consume(token);

          expect(result.success).toBe(false);
          expect(result.httpCode).toBe(401);
          // eslint-disable-next-line @typescript-eslint/unbound-method
          expect(mockMagicLinkRepo.consume).not.toHaveBeenCalled();
        }
      );

      it("does not touch the repository when the feature is disabled", async () => {
        arrangeValidToken();
        mockMagicLinkRepo.consume.mockResolvedValue(true);

        const result = await service.consume(token);

        expect(result.success).toBe(true);
        // eslint-disable-next-line @typescript-eslint/unbound-method
        expect(mockAccountSecurityRepo.findByUserId).not.toHaveBeenCalled();
      });
    });
  });
});
