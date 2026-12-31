import { IDatabaseAdapter } from "../infra/databases/types";
import { ICryptoAdapter } from "../infra/security/types";
import { AuditSink, AuditSinkErrorHandler } from "../infra/audit/auditor";
import { UserId } from "../repositories/contracts";
import {
  AuthResult,
  SignupResult,
  LoginResult,
  ChangePasswordResult,
  RequestMagicLinkResult,
  VerifyMagicLinkResult,
  ConsumeMagicLinkResult,
  RequestRecoveryResult,
  ConfirmRecoveryResult,
  RequestEmailVerificationResult,
  ConfirmEmailVerificationResult
} from "../types";

export type AuthType = "credentials" | "magicLink" | "recovery" | "emailVerification";

export interface ICredentialsMethods {
  readonly signup: (
    email: string,
    username: string,
    password: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ) => Promise<AuthResult<SignupResult>>;
  readonly login: (
    email: string,
    password: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<LoginResult>>;
  readonly changePassword: (
    userId: string,
    currentPassword: string,
    newPassword: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ) => Promise<AuthResult<ChangePasswordResult>>;
}

export interface IMagicLinkMethods {
  readonly request: (
    email: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<RequestMagicLinkResult>>;
  readonly verify: (
    token: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<VerifyMagicLinkResult>>;
  readonly consume: (
    token: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<ConsumeMagicLinkResult>>;
}

/**
 * What OwlAuth hands the application so it can deliver a recovery message.
 *
 * OwlAuth does not send email. This is the only place the recovery token is exposed, and it
 * is handed over for exactly one purpose: putting it in a message to the address OwlAuth
 * verified it belongs to. Do not log it, store it, or return it in an HTTP response.
 */
export type RecoveryDelivery = {
  userId: UserId;
  email: string;
  /** The single-use recovery token, in `selector.verifier` form. */
  token: string;
  /** `baseUrl` with the token attached, present only when `baseUrl` is configured. */
  url?: string;
  expiresAt: Date;
  correlationId?: string;
};

export type RecoveryOptions = {
  /**
   * Called once per issued token, and only for an address that belongs to an account
   * eligible to recover.
   *
   * It runs in the background: OwlAuth queues the token write and this call to start after
   * `request()` has resolved, and does not wait for a returned promise. Whether your HTTP
   * response has been written by then depends on your framework. A throw or rejection is
   * contained, reported as a `PASSWORD_RECOVERY_FAILURE` audit event, and never changes the
   * result; the callback's error itself is not logged, because it may contain the token.
   * Enqueueing the message is still recommended, so a send that fails can be retried.
   */
  deliver: (delivery: RecoveryDelivery) => void | Promise<void>;
  /**
   * When set, `delivery.url` is this URL with its `token` query parameter set to the token.
   * Other query parameters and any fragment are kept.
   */
  baseUrl?: string;
  /** How long an issued token stays valid. Defaults to 15; must be between 5 and 60. */
  tokenTtlMinutes?: number;
};

export interface IRecoveryMethods {
  /**
   * Begin recovery for an email address.
   *
   * The result is identical for every address, so it reveals nothing about which accounts
   * exist. Rate limiting is the application's responsibility.
   */
  readonly request: (
    email: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<RequestRecoveryResult>>;
  readonly confirm: (
    token: string,
    newPassword: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ) => Promise<AuthResult<ConfirmRecoveryResult>>;
}

/**
 * What OwlAuth hands the application so it can deliver a verification message.
 *
 * OwlAuth does not send email. Put the token or `url` in a message to `email`, and nowhere
 * else: do not log it, store it, or return it in an HTTP response.
 */
export type EmailVerificationDelivery = {
  userId: UserId;
  email: string;
  /** The single-use verification token, in `selector.verifier` form. */
  token: string;
  /** `baseUrl` with the token (and any accepted `redirectUrl`) attached, when configured. */
  url?: string;
  /** The redirect the caller asked for, present only when it is on the allow-list. */
  redirectUrl?: string;
  expiresAt: Date;
  correlationId?: string;
};

/** The flows a verified email can be required for. */
export type VerifiedEmailRequirement = "login" | "magicLink" | "recovery";

export type EmailVerificationOptions = {
  /**
   * Called once per issued token, in the background after `request()` (or signup) has
   * resolved. A throw or rejection is contained and reported as an
   * `EMAIL_VERIFICATION_FAILURE` audit event; the callback's error itself is not logged,
   * because it may contain the token.
   */
  deliver: (delivery: EmailVerificationDelivery) => void | Promise<void>;
  /**
   * When set, `delivery.url` is this URL with its `token` query parameter set to the token,
   * and its `redirect` parameter set to an accepted `redirectUrl`. Other query parameters and
   * any fragment are kept.
   */
  baseUrl?: string;
  /**
   * The only values `request(email, { redirectUrl })` accepts. Each must be an absolute
   * http(s) URL without credentials; comparison is exact after URL normalisation. Any other
   * `redirectUrl` is rejected with a 400. When empty or omitted, no redirect is accepted.
   */
  allowedRedirectUrls?: string[];
  /** How long an issued token stays valid. Defaults to 60; must be between 5 and 1440. */
  tokenTtlMinutes?: number;
  /**
   * When true, signup creates the account as `pending_email_verification` and sends a
   * verification token in the background. Defaults to false: signups stay `active`.
   */
  requireOnSignup?: boolean;
  /**
   * Flows that refuse an account whose email has not been verified (`email_verified_at` is
   * not set). Defaults to none.
   */
  requireVerifiedEmailFor?: VerifiedEmailRequirement[];
};

export interface IEmailVerificationMethods {
  /**
   * Send a verification token for an email address.
   *
   * The result is identical for every address, so it reveals nothing about which accounts
   * exist or are verified. The only error is a `redirectUrl` that is not on the allow-list,
   * which is checked before any lookup. Rate limiting is the application's responsibility.
   */
  readonly request: (
    email: string,
    options?: { redirectUrl?: string; correlationId?: string }
  ) => Promise<AuthResult<RequestEmailVerificationResult>>;
  /** Verify the address. Issues no session and no application token. */
  readonly confirm: (
    token: string,
    options?: { correlationId?: string }
  ) => Promise<AuthResult<ConfirmEmailVerificationResult>>;
}

export interface IAuthMethods {
  credentials: ICredentialsMethods;
  magicLink: IMagicLinkMethods;
  recovery: IRecoveryMethods;
  emailVerification: IEmailVerificationMethods;
}

/**
 * Maps only the auth method groups that were requested at initialisation.
 *
 * `T` is constrained to the union of `AuthType` values supplied to `createAuthManager()`.
 * For example, `IAuthManager<"credentials">` exposes only `manager.credentials`;
 * `IAuthManager<"credentials" | "magicLink">` exposes both.
 *
 * When no type argument is provided the default `T = AuthType` means both
 * `credentials` and `magicLink` are present — useful when writing generic
 * utility code that accepts any fully-configured manager.
 */
export type IAuthManager<T extends AuthType = AuthType> = {
  [K in T]: IAuthMethods[K];
} & {
  readonly disconnectDB: () => Promise<void>;
};

export type BaseAuthOptions<T extends AuthType = AuthType> = {
  authTypes?: T[];
  blockedPasswords?: string[];
  magicLinkBaseUrl?: string;
  cryptoAdapter?: ICryptoAdapter;
  customMaskingKeys?: string[];
  pwnedPasswordFailClosed?: boolean;
  usernameValidator?: (username: string) => boolean;
  accountSecurity?: boolean;
  /** Required when `authTypes` includes `"recovery"`, and ignored otherwise. */
  recovery?: RecoveryOptions;
  /** Required when `authTypes` includes `"emailVerification"`, and rejected otherwise. */
  emailVerification?: EmailVerificationOptions;
  /** Receives this manager's authentication events. Defaults to the console. */
  auditSink?: AuditSink;
  /** Called when `auditSink` throws or rejects. Defaults to logging the failure. */
  onAuditSinkError?: AuditSinkErrorHandler;
};

export type AuthOptions<T extends AuthType = AuthType> = BaseAuthOptions<T> & {
  adapter: IDatabaseAdapter;
};
