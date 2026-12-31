import { CredentialsAuthStrategy } from "./CredentialsStrategy";
import { AuthService } from "../services/auth.service";
import { AccountSecurityRepository, AuthDB, UserRepository } from "../repositories/contracts";
import { AuthOptions, IAuthMethods } from "../core/types";
import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";
import { Mutable } from "./types";
import { AuthType } from "../core/types";

jest.mock("../services/auth.service");

describe("CredentialsAuthStrategy", () => {
  const mockLogger = {} as IAuditLogger;
  let strategy: CredentialsAuthStrategy;
  let mockDb: AuthDB;
  let mockOptions: AuthOptions<AuthType>;
  let mockSignup: jest.Mock;
  let mockLogin: jest.Mock;
  let mockChangePassword: jest.Mock;

  beforeEach(() => {
    jest.clearAllMocks();
    mockSignup = jest.fn().mockResolvedValue({ success: true });
    mockLogin = jest.fn().mockResolvedValue({ success: true });
    mockChangePassword = jest.fn().mockResolvedValue({ success: true });

    (AuthService as jest.MockedClass<typeof AuthService>).mockImplementation(
      () =>
        ({
          signup: mockSignup,
          login: mockLogin,
          changePassword: mockChangePassword
        }) as unknown as AuthService
    );

    strategy = new CredentialsAuthStrategy();
    mockDb = {
      userRepo: {} as UserRepository,
      close: jest.fn() as unknown as () => Promise<void>
    };
    mockOptions = {
      adapter: {} as unknown as ICryptoAdapter
    } as unknown as AuthOptions<AuthType>;
  });

  it("should register signup, login, and changePassword methods under target.credentials", () => {
    const target: Mutable<Partial<IAuthMethods>> = {};
    strategy.register(target, mockDb, mockOptions, mockLogger);

    expect(target.credentials).toBeDefined();
    if (target.credentials) {
      expect(target.credentials.signup).toBeDefined();
      expect(target.credentials.login).toBeDefined();
      expect(target.credentials.changePassword).toBeDefined();
      expect(typeof target.credentials.signup).toBe("function");
    }
  });

  describe("account security repository wiring", () => {
    const accountSecurityRepo = {} as AccountSecurityRepository;

    function expectRepoPassed(expected: AccountSecurityRepository | undefined): void {
      expect(AuthService).toHaveBeenCalledWith(
        mockDb.userRepo,
        expect.anything(),
        mockLogger,
        undefined,
        undefined,
        expected,
        undefined
      );
    }

    it("passes the repository when the option is enabled and the adapter provides one", () => {
      mockDb = { ...mockDb, accountSecurityRepo };

      strategy.register({}, mockDb, { ...mockOptions, accountSecurity: true }, mockLogger);

      expectRepoPassed(accountSecurityRepo);
    });

    // A custom adapter may return a repository regardless of configuration. Enforcement
    // must still follow the option, otherwise policy switches on without being asked for.
    it("ignores a supplied repository when the option is disabled", () => {
      mockDb = { ...mockDb, accountSecurityRepo };

      strategy.register({}, mockDb, { ...mockOptions, accountSecurity: false }, mockLogger);

      expectRepoPassed(undefined);
    });

    it("ignores a supplied repository when the option is absent", () => {
      mockDb = { ...mockDb, accountSecurityRepo };

      strategy.register({}, mockDb, mockOptions, mockLogger);

      expectRepoPassed(undefined);
    });

    it("passes undefined when neither the option nor a repository is present", () => {
      strategy.register({}, mockDb, mockOptions, mockLogger);

      expectRepoPassed(undefined);
    });
  });

  describe("option merging", () => {
    it("should use optionsOverride.blockedPasswords and fall back to global pwnedPasswordFailClosed in signup", async () => {
      mockOptions = {
        blockedPasswords: ["global"],
        pwnedPasswordFailClosed: true
      } as unknown as AuthOptions<AuthType>;
      const target: Mutable<Partial<IAuthMethods>> = {};
      strategy.register(target, mockDb, mockOptions, mockLogger);

      await target.credentials!.signup("a@b.com", "user", "pass", {
        blockedPasswords: ["override"]
      });

      expect(mockSignup).toHaveBeenCalledWith(
        "a@b.com",
        "user",
        "pass",
        expect.objectContaining({ blockedPasswords: ["override"], pwnedPasswordFailClosed: true })
      );
    });

    it("should fall back to global options when no override provided in signup", async () => {
      mockOptions = {
        blockedPasswords: ["global"],
        pwnedPasswordFailClosed: false
      } as unknown as AuthOptions<AuthType>;
      const target: Mutable<Partial<IAuthMethods>> = {};
      strategy.register(target, mockDb, mockOptions, mockLogger);

      await target.credentials!.signup("a@b.com", "user", "pass");

      expect(mockSignup).toHaveBeenCalledWith(
        "a@b.com",
        "user",
        "pass",
        expect.objectContaining({ blockedPasswords: ["global"], pwnedPasswordFailClosed: false })
      );
    });

    it("should use optionsOverride values over global options in changePassword", async () => {
      mockOptions = {
        blockedPasswords: ["global"],
        pwnedPasswordFailClosed: false
      } as unknown as AuthOptions<AuthType>;
      const target: Mutable<Partial<IAuthMethods>> = {};
      strategy.register(target, mockDb, mockOptions, mockLogger);

      await target.credentials!.changePassword("1", "old", "new", {
        blockedPasswords: ["override"],
        pwnedPasswordFailClosed: true
      });

      expect(mockChangePassword).toHaveBeenCalledWith(
        "1",
        "old",
        "new",
        expect.objectContaining({ blockedPasswords: ["override"], pwnedPasswordFailClosed: true })
      );
    });

    it("should fall back to global options in changePassword when no override provided", async () => {
      mockOptions = {
        blockedPasswords: ["global"],
        pwnedPasswordFailClosed: true
      } as unknown as AuthOptions<AuthType>;
      const target: Mutable<Partial<IAuthMethods>> = {};
      strategy.register(target, mockDb, mockOptions, mockLogger);

      await target.credentials!.changePassword("1", "old", "new");

      expect(mockChangePassword).toHaveBeenCalledWith(
        "1",
        "old",
        "new",
        expect.objectContaining({ blockedPasswords: ["global"], pwnedPasswordFailClosed: true })
      );
    });
  });
});
