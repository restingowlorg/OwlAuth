import {
  AccountSecurityRepository,
  ActionTokenPurpose,
  ActionTokenRepository,
  SafeUser,
  UserRepository
} from "../repositories/contracts";
import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";
import { EmailVerificationDelivery } from "../core/types";
import {
  AuthResult,
  ConfirmEmailVerificationResult,
  RequestEmailVerificationResult
} from "../types";
import { isAuthenticationPermitted } from "../utils/account-status";
import {
  SELECTOR_BYTES,
  VERIFIER_BYTES,
  buildTokenUrl,
  enforceMinimumDuration,
  parseActionToken,
  runAfterResponse
} from "./action-token.helpers";

/** Every token this service issues or accepts is bound to this purpose. */
const PURPOSE: ActionTokenPurpose = "email_verification";

export const DEFAULT_EMAIL_VERIFICATION_TTL_MINUTES = 60;
export const MIN_EMAIL_VERIFICATION_TTL_MINUTES = 5;
export const MAX_EMAIL_VERIFICATION_TTL_MINUTES = 24 * 60;

/** One response for every rejected token, so nothing reveals which selectors exist. */
const INVALID_TOKEN_MESSAGE = "Invalid or expired verification token";

const REDIRECT_NOT_ALLOWED_MESSAGE = "Redirect URL is not allowed.";

/**
 * Normalise a redirect URL for exact comparison, or return `null` if it is not an absolute
 * http(s) URL without credentials. Used both to validate the configured allow-list and to
 * compare a caller's value against it.
 */
export function normalizeRedirectUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length === 0) return null;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }

  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username || url.password) return null;

  return url.toString();
}

export type EmailVerificationServiceConfig = {
  deliver: (delivery: EmailVerificationDelivery) => void | Promise<void>;
  baseUrl?: string;
  /** Already normalised with `normalizeRedirectUrl`. */
  allowedRedirectUrls?: readonly string[];
  tokenTtlMinutes?: number;
};

type RequestOptions = { redirectUrl?: string; correlationId?: string };

/**
 * Email verification: proof that the user controls the mailbox on their local account.
 *
 * A verification token authorises exactly one thing, marking the address verified. It grants
 * no session, and OwlAuth issues no bearer, access, refresh or JWT token when it is used.
 * Changing the address is out of scope; it needs recent authentication and its own design.
 */
export class EmailVerificationService {
  /** Minimum duration of every `request()` call, as for password recovery. */
  private static readonly MIN_REQUEST_RESPONSE_TIME_MS = 300;

  private readonly tokenTtlMs: number;
  private readonly allowedRedirectUrls: ReadonlySet<string>;

  constructor(
    private readonly users: UserRepository,
    private readonly actionTokens: ActionTokenRepository,
    private readonly accountSecurity: AccountSecurityRepository,
    private readonly crypto: ICryptoAdapter,
    private readonly logger: IAuditLogger,
    private readonly config: EmailVerificationServiceConfig
  ) {
    this.tokenTtlMs =
      (config.tokenTtlMinutes ?? DEFAULT_EMAIL_VERIFICATION_TTL_MINUTES) * 60 * 1000;
    this.allowedRedirectUrls = new Set(config.allowedRedirectUrls ?? []);
  }

  private failure(
    reason: string,
    fields: { userId?: string; email?: string; correlationId?: string }
  ): void {
    this.logger.audit({
      type: "EMAIL_VERIFICATION_FAILURE",
      ...(fields.userId ? { userId: fields.userId } : {}),
      ...(fields.email ? { email: fields.email } : {}),
      metadata: { reason },
      correlationId: fields.correlationId
    });
  }

  /**
   * Send a verification token. Always reports acceptance, whatever happened internally,
   * except for a redirect that is not on the allow-list.
   *
   * The redirect is checked first, against configuration only, so that 400 is the same for
   * every address. After that every path does one lookup and comparable crypto work, waits
   * for the minimum duration, and leaves everything account-specific — the status check,
   * token write and delivery — to run after the response, as recovery does.
   */
  async request(
    email: string,
    options?: RequestOptions
  ): Promise<AuthResult<RequestEmailVerificationResult>> {
    let redirectUrl: string | undefined;
    if (options?.redirectUrl !== undefined) {
      const normalized = normalizeRedirectUrl(options.redirectUrl);
      if (!normalized || !this.allowedRedirectUrls.has(normalized)) {
        this.failure("Redirect URL not allowed", {
          email,
          correlationId: options.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: REDIRECT_NOT_ALLOWED_MESSAGE,
          httpCode: 400
        };
      }
      redirectUrl = normalized;
    }

    const startedAt = Date.now();
    let afterResponse: () => void | Promise<void>;

    try {
      const user = await this.users.findByEmail(email);

      const decoy = this.crypto.generateToken(VERIFIER_BYTES);
      await this.crypto.hashToken(`${PURPOSE}:${decoy}`);

      if (!user) {
        afterResponse = () =>
          this.failure("User not found", { email, correlationId: options?.correlationId });
      } else {
        const expiresAt = new Date(startedAt + this.tokenTtlMs);
        afterResponse = () =>
          this.issueAndDeliver(user, expiresAt, redirectUrl, options?.correlationId);
      }
    } catch (err: unknown) {
      afterResponse = () => {
        this.logger.error(
          "Email verification request exception",
          err,
          { email },
          options?.correlationId
        );
        this.failure("Internal error", { email, correlationId: options?.correlationId });
      };
    }

    await enforceMinimumDuration(startedAt, EmailVerificationService.MIN_REQUEST_RESPONSE_TIME_MS);
    runAfterResponse(afterResponse);

    return {
      success: true,
      data: null,
      message:
        "If an account needs verifying for this email, a verification message has been sent.",
      httpCode: 202
    };
  }

  /**
   * Send a token to an account signup has just created. Queued like `request()`, so signup's
   * own response does not wait for the token write or delivery.
   */
  issueForNewAccount(user: Pick<SafeUser, "id" | "email">, correlationId?: string): void {
    const expiresAt = new Date(Date.now() + this.tokenTtlMs);
    runAfterResponse(() => this.issueAndDeliver(user, expiresAt, undefined, correlationId));
  }

  /** Everything that runs only for a known account, after the response. */
  private async issueAndDeliver(
    user: Pick<SafeUser, "id" | "email">,
    expiresAt: Date,
    redirectUrl: string | undefined,
    correlationId: string | undefined
  ): Promise<void> {
    const fields = { userId: user.id, email: user.email, correlationId };

    try {
      const state = await this.accountSecurity.findByUserId(user.id);

      if (!state || !isAuthenticationPermitted(state.status)) {
        this.failure("Account status does not permit verification", fields);
        return;
      }

      if (state.emailVerifiedAt) {
        this.failure("Email already verified", fields);
        return;
      }

      const selector = this.crypto.generateToken(SELECTOR_BYTES);
      const verifier = this.crypto.generateToken(VERIFIER_BYTES);
      const tokenHash = await this.crypto.hashToken(`${PURPOSE}:${verifier}`);

      const record = await this.actionTokens.createSuperseding({
        userId: user.id,
        purpose: PURPOSE,
        selector,
        tokenHash,
        expiresAt
      });

      if (!record) {
        this.logger.error(
          "Failed to create email verification token",
          new Error("DB write failed"),
          { userId: user.id },
          correlationId
        );
        this.failure("Verification token storage failed", fields);
        return;
      }

      this.logger.audit({
        type: "EMAIL_VERIFICATION_REQUESTED",
        userId: user.id,
        email: user.email,
        ...(redirectUrl ? { metadata: { redirectRequested: true } } : {}),
        correlationId
      });

      const token = `${selector}.${verifier}`;
      const url = this.config.baseUrl
        ? buildTokenUrl(this.config.baseUrl, {
            token,
            ...(redirectUrl ? { redirect: redirectUrl } : {})
          })
        : undefined;

      await this.deliverToken(
        {
          userId: user.id,
          email: user.email,
          token,
          ...(url ? { url } : {}),
          ...(redirectUrl ? { redirectUrl } : {}),
          expiresAt,
          ...(correlationId ? { correlationId } : {})
        },
        fields
      );
    } catch (err: unknown) {
      this.logger.error(
        "Email verification issue exception",
        err,
        { userId: user.id },
        correlationId
      );
      this.failure("Internal error", fields);
    }
  }

  /**
   * Hand the token to the application. The callback's error is never forwarded: it may
   * contain the token or URL, so a fixed message is logged instead.
   */
  private async deliverToken(
    delivery: EmailVerificationDelivery,
    fields: { userId: string; email: string; correlationId?: string }
  ): Promise<void> {
    try {
      await this.config.deliver(delivery);
    } catch {
      this.logger.error(
        "Email verification delivery failed",
        new Error("delivery callback threw"),
        { userId: fields.userId },
        fields.correlationId
      );
      this.failure("Verification delivery failed", fields);
    }
  }

  private rejectToken(
    reason: string,
    correlationId: string | undefined,
    userId?: string
  ): AuthResult<ConfirmEmailVerificationResult> {
    this.failure(reason, { userId, correlationId });

    return {
      success: false,
      data: undefined,
      message: INVALID_TOKEN_MESSAGE,
      httpCode: 400
    };
  }

  /**
   * Verify the address. The token is checked, then spent and the account marked verified in
   * one repository operation, so a failed write leaves both unchanged where the adapter can
   * guarantee it. No session or application token is created.
   */
  async confirm(
    token: string,
    options?: { correlationId?: string }
  ): Promise<AuthResult<ConfirmEmailVerificationResult>> {
    const correlationId = options?.correlationId;

    try {
      const parsed = parseActionToken(token);
      if (!parsed) return this.rejectToken("Malformed token", correlationId);

      const record = await this.actionTokens.findBySelector(parsed.selector, PURPOSE);

      if (!record || record.usedAt || record.expiresAt.getTime() < Date.now()) {
        const reason = !record
          ? "Token not found"
          : record.usedAt
            ? "Token already used"
            : "Token expired";
        return this.rejectToken(reason, correlationId, record?.userId);
      }

      const match = await this.crypto.verifyToken(
        `${PURPOSE}:${parsed.verifier}`,
        record.tokenHash
      );
      if (!match) return this.rejectToken("Token mismatch", correlationId, record.userId);

      const commit = await this.actionTokens.commitEmailVerification({
        selector: parsed.selector,
        purpose: PURPOSE,
        userId: record.userId
      });

      if (!commit.ok) {
        if (commit.reason === "already_used") {
          return this.rejectToken("Token already used (race)", correlationId, record.userId);
        }

        if (commit.reason === "not_permitted") {
          // Same response as a bad token, so the account's status is not revealed.
          return this.rejectToken(
            "Account status does not permit verification",
            correlationId,
            record.userId
          );
        }

        this.logger.error(
          "Account state update failed during email verification",
          new Error("Database update failed"),
          { userId: record.userId },
          correlationId
        );
        this.failure("Account state update failed", { userId: record.userId, correlationId });
        return {
          success: false,
          data: undefined,
          message: "Failed to verify email address",
          httpCode: 500
        };
      }

      this.logger.audit({
        type: "EMAIL_VERIFIED",
        userId: record.userId,
        metadata: {
          previousStatus: commit.previousStatus,
          alreadyVerified: commit.alreadyVerified
        },
        correlationId
      });

      return {
        success: true,
        data: { userId: record.userId, alreadyVerified: commit.alreadyVerified },
        message: "Email address verified",
        httpCode: 200
      };
    } catch (err: unknown) {
      // The token is attacker-supplied, so internals stay in diagnostics.
      this.logger.error("Email verification confirm exception", err, undefined, correlationId);
      this.failure("Internal error", { correlationId });

      return {
        success: false,
        data: undefined,
        message: "Failed to verify email address",
        httpCode: 500
      };
    }
  }
}
