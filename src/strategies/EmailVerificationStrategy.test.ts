import { initAuthServices } from "../core/auth.service.init";
import { AuthOptions, AuthType, EmailVerificationOptions, IAuthMethods } from "../core/types";
import { IAuditLogger } from "../infra/security/types";
import {
  AccountSecurityRepository,
  ActionTokenRepository,
  AuthDB,
  UserRepository
} from "../repositories/contracts";
import { EmailVerificationService } from "../services/email-verification.service";
import { buildEmailVerificationService } from "./EmailVerificationStrategy";

describe("buildEmailVerificationService", () => {
  const logger = { audit: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() };
  let db: AuthDB;
  let deliver: jest.Mock;

  function options(
    emailVerification: Partial<EmailVerificationOptions> | undefined,
    accountSecurity = true
  ): AuthOptions<AuthType> {
    return {
      adapter: {} as AuthOptions<AuthType>["adapter"],
      authTypes: ["credentials", "emailVerification"],
      accountSecurity,
      emailVerification: emailVerification as EmailVerificationOptions
    };
  }

  function build(opts: AuthOptions<AuthType>): EmailVerificationService {
    return buildEmailVerificationService(db, opts, logger as IAuditLogger);
  }

  beforeEach(() => {
    deliver = jest.fn();
    db = {
      userRepo: {} as UserRepository,
      actionTokenRepo: {} as ActionTokenRepository,
      accountSecurityRepo: {} as AccountSecurityRepository,
      close: jest.fn() as unknown as () => Promise<void>
    };
  });

  it("builds the service from valid options", () => {
    expect(build(options({ deliver }))).toBeInstanceOf(EmailVerificationService);
  });

  it("requires account identity state to be enabled", () => {
    expect(() => build(options({ deliver }, false))).toThrow("'accountSecurity: true'");
  });

  it("requires an account security store", () => {
    db = { ...db, accountSecurityRepo: undefined };
    expect(() => build(options({ deliver }))).toThrow("'accountSecurity: true'");
  });

  it("requires an action token store", () => {
    db = { ...db, actionTokenRepo: undefined };
    expect(() => build(options({ deliver }))).toThrow("action token repository");
  });

  it.each([
    ["missing options", undefined],
    ["no deliver", {}],
    ["a non-function deliver", { deliver: "send" as unknown as () => void }]
  ])("requires a deliver callback: %s", (_label, emailVerification) => {
    expect(() => build(options(emailVerification))).toThrow("'emailVerification.deliver'");
  });

  it.each([4, 1441, 30.5])("rejects a token lifetime of %p minutes", (tokenTtlMinutes) => {
    expect(() => build(options({ deliver, tokenTtlMinutes }))).toThrow(
      "'emailVerification.tokenTtlMinutes' must be a whole number of minutes between 5 and 1440"
    );
  });

  it.each([5, 60, 1440])("accepts a token lifetime of %p minutes", (tokenTtlMinutes) => {
    expect(() => build(options({ deliver, tokenTtlMinutes }))).not.toThrow();
  });

  it.each(["/verify", "javascript:alert(1)", "https://user:pw@app.example/"])(
    "rejects a baseUrl of %p",
    (baseUrl) => {
      expect(() => build(options({ deliver, baseUrl }))).toThrow("'emailVerification.baseUrl'");
    }
  );

  it.each(["/welcome", "//evil.example", "javascript:alert(1)", "ftp://app.example/"])(
    "rejects an allow-list entry of %p",
    (entry) => {
      expect(() =>
        build(options({ deliver, allowedRedirectUrls: ["https://app.example/ok", entry] }))
      ).toThrow("'emailVerification.allowedRedirectUrls'");
    }
  );

  it("rejects an unknown flow in requireVerifiedEmailFor", () => {
    expect(() =>
      build(
        options({
          deliver,
          requireVerifiedEmailFor: [
            "login",
            "oidc"
          ] as unknown as EmailVerificationOptions["requireVerifiedEmailFor"]
        })
      )
    ).toThrow("'emailVerification.requireVerifiedEmailFor' accepts only");
  });
});

describe("initAuthServices email verification wiring", () => {
  const actionTokenRepo = {} as ActionTokenRepository;
  const accountSecurityRepo = {} as AccountSecurityRepository;

  function db(): AuthDB {
    return {
      userRepo: {} as UserRepository,
      actionTokenRepo,
      accountSecurityRepo,
      close: jest.fn<Promise<void>, []>().mockResolvedValue(undefined)
    };
  }

  it("exposes request and confirm when the flow is enabled", () => {
    const methods: Partial<IAuthMethods> = initAuthServices(db(), {
      adapter: {} as AuthOptions<AuthType>["adapter"],
      authTypes: ["credentials", "emailVerification"],
      accountSecurity: true,
      emailVerification: { deliver: jest.fn() }
    });

    expect(typeof methods.emailVerification?.request).toBe("function");
    expect(typeof methods.emailVerification?.confirm).toBe("function");
  });

  // A policy that requires a verified email, without the flow that verifies one, would lock
  // every account out with no way back in.
  it("refuses email verification options without the flow in authTypes", () => {
    expect(() =>
      initAuthServices(db(), {
        adapter: {} as AuthOptions<AuthType>["adapter"],
        authTypes: ["credentials"],
        accountSecurity: true,
        emailVerification: { deliver: jest.fn(), requireVerifiedEmailFor: ["login"] }
      })
    ).toThrow('"emailVerification" is not in authTypes');
  });

  it("does not expose the flow when it is not enabled", () => {
    const methods = initAuthServices(db(), {
      adapter: {} as AuthOptions<AuthType>["adapter"],
      authTypes: ["credentials"]
    });

    expect(methods.emailVerification).toBeUndefined();
  });
});
