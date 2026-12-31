import {
  AccountSecurityRepository,
  ActionTokenPurpose,
  ActionTokenRepository,
  UserRepository
} from "../repositories/contracts";
import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";
import { RecoveryDelivery } from "../core/types";
import { AuthResult, ConfirmRecoveryResult, RequestRecoveryResult } from "../types";
import { isAuthenticationPermitted } from "../utils/account-status";
import { PasswordPolicyFailure, checkNewPassword } from "../utils/password-policy";
import {
  SELECTOR_BYTES,
  VERIFIER_BYTES,
  buildTokenUrl,
  enforceMinimumDuration,
  parseActionToken,
  runAfterResponse
} from "./action-token.helpers";

/** Every token this service issues or accepts is bound to this purpose. */
const PURPOSE: ActionTokenPurpose = "password_recovery";

export const DEFAULT_RECOVERY_TTL_MINUTES = 15;
export const MIN_RECOVERY_TTL_MINUTES = 5;
export const MAX_RECOVERY_TTL_MINUTES = 60;

/**
 * Every rejected token gets this one response, whatever was wrong with it. Distinguishing
 * "no such token" from "expired" would tell an attacker which selectors exist.
 */
const INVALID_TOKEN_MESSAGE = "Invalid or expired recovery token";

type PolicyResponse = { reason: string; message: string; httpCode: number };

const RECOVERY_POLICY_FAILURES: Record<PasswordPolicyFailure, PolicyResponse> = {
  too_long: {
    reason: "Password exceeds maximum length",
    message: "Password must be 72 characters or less.",
    httpCode: 400
  },
  blocked: {
    reason: "New password contains blocked keywords",
    message: "New password cannot contain username, email, or blocked words",
    httpCode: 400
  },
  weak: { reason: "New password too weak", message: "New password too weak", httpCode: 400 },
  breached: {
    reason: "New password found in data breach",
    message: "New password found in data breach",
    httpCode: 400
  },
  check_unavailable: {
    reason: "Breached password check failed (Fail-Closed)",
    message: "Security check unavailable. Please try again later.",
    httpCode: 503
  }
};

export type RecoveryServiceConfig = {
  deliver: (delivery: RecoveryDelivery) => void | Promise<void>;
  baseUrl?: string;
  tokenTtlMinutes?: number;
};

/**
 * Password recovery: a way back in for someone who cannot authenticate with their password.
 *
 * Deliberately separate from magic-link login. A magic link *is* an authentication
 * credential; a recovery token authorises exactly one action, replacing the password, and
 * grants no session of its own. OwlAuth issues no bearer, access, refresh or JWT token here.
 */
export class RecoveryService {
  /**
   * Minimum duration of every `request()` call.
   *
   * Together with moving all address-dependent work after the response, this keeps the
   * duration from answering the question the identical response body refuses to. It is a
   * floor, not a guarantee of identical timing.
   */
  private static readonly MIN_REQUEST_RESPONSE_TIME_MS = 300;

  private readonly tokenTtlMs: number;

  constructor(
    private readonly users: UserRepository,
    private readonly actionTokens: ActionTokenRepository,
    private readonly crypto: ICryptoAdapter,
    private readonly logger: IAuditLogger,
    private readonly config: RecoveryServiceConfig,
    private readonly accountSecurity?: AccountSecurityRepository,
    private readonly requireVerifiedEmail = false
  ) {
    this.tokenTtlMs = (config.tokenTtlMinutes ?? DEFAULT_RECOVERY_TTL_MINUTES) * 60 * 1000;
  }

  /**
   * An account that may not authenticate may not recover either, exactly as it may not
   * rotate its own password. Recovery would otherwise be a way around a `disabled` status.
   */
  private async recoveryBlockReason(userId: string): Promise<string | null> {
    if (!this.accountSecurity) return null;

    const accountState = await this.accountSecurity.findByUserId(userId);
    if (!accountState || !isAuthenticationPermitted(accountState.status)) {
      return "Account status does not permit recovery";
    }

    // Recovery proves control of the mailbox only if the mailbox was proven to be the
    // user's. With the policy on, an unverified address cannot be used to take the account.
    if (this.requireVerifiedEmail && !accountState.emailVerifiedAt) {
      return "Email not verified";
    }

    return null;
  }

  /** The one response every `request()` path returns, padded to the minimum duration. */
  private async acceptedResponse(startedAt: number): Promise<AuthResult<RequestRecoveryResult>> {
    await enforceMinimumDuration(startedAt, RecoveryService.MIN_REQUEST_RESPONSE_TIME_MS);

    return {
      success: true,
      data: null,
      message: "If an account exists for this email, recovery instructions have been sent.",
      httpCode: 202
    };
  }

  /**
   * Begin recovery. Always reports acceptance, whatever happened internally.
   *
   * Before the response, every path does the same things: one lookup and comparable crypto
   * work, then the wait for the minimum duration. Everything else, on every path, is queued
   * to run after `request()` has resolved: the "unknown address" audit event, the error
   * report, and for a known account the status check, token write and delivery. Each path
   * still emits an audit event saying what really occurred, so an operator watching the sink
   * can tell an unknown address from a storage failure even though the caller cannot.
   *
   * This keeps that work out of the awaited path. It does not make response times
   * identical: the lookup itself, and load on the process, can still vary.
   */
  async request(
    email: string,
    options?: { correlationId?: string }
  ): Promise<AuthResult<RequestRecoveryResult>> {
    const startedAt = Date.now();
    let afterResponse: () => void | Promise<void>;

    try {
      const user = await this.users.findByEmail(email);

      // Comparable crypto work on both paths before the response. The hash keeps the
      // unknown-address path from finishing faster than the known-address one would.
      const decoy = this.crypto.generateToken(VERIFIER_BYTES);
      await this.crypto.hashToken(`${PURPOSE}:${decoy}`);

      if (!user) {
        afterResponse = () =>
          this.logger.audit({
            type: "PASSWORD_RECOVERY_FAILURE",
            email,
            metadata: { reason: "User not found" },
            correlationId: options?.correlationId
          });
      } else {
        // Expiry counts from when the request arrived, so the wait for the minimum duration
        // does not shorten the token's lifetime.
        const expiresAt = new Date(startedAt + this.tokenTtlMs);
        afterResponse = () => this.issueAndDeliver(user, expiresAt, options);
      }
    } catch (err: unknown) {
      afterResponse = () => {
        this.logger.error("Recovery request exception", err, { email }, options?.correlationId);
        this.logger.audit({
          type: "PASSWORD_RECOVERY_FAILURE",
          email,
          metadata: { reason: "Internal error" },
          correlationId: options?.correlationId
        });
      };
    }

    const response = await this.acceptedResponse(startedAt);
    runAfterResponse(afterResponse);
    return response;
  }

  /**
   * Account-status check, token issuance and delivery: everything that runs only for a
   * known account. Called after the response, so none of it adds to the response time.
   */
  private async issueAndDeliver(
    user: { id: string; email: string },
    expiresAt: Date,
    options?: { correlationId?: string }
  ): Promise<void> {
    try {
      const blockReason = await this.recoveryBlockReason(user.id);
      if (blockReason) {
        this.logger.audit({
          type: "PASSWORD_RECOVERY_FAILURE",
          userId: user.id,
          email: user.email,
          metadata: { reason: blockReason },
          correlationId: options?.correlationId
        });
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
          "Failed to create recovery token",
          new Error("DB write failed"),
          { userId: user.id },
          options?.correlationId
        );
        this.logger.audit({
          type: "PASSWORD_RECOVERY_FAILURE",
          userId: user.id,
          email: user.email,
          metadata: { reason: "Recovery token storage failed" },
          correlationId: options?.correlationId
        });
        return;
      }

      this.logger.audit({
        type: "PASSWORD_RECOVERY_REQUESTED",
        userId: user.id,
        email: user.email,
        correlationId: options?.correlationId
      });

      void this.deliverToken(
        {
          userId: user.id,
          email: user.email,
          token: `${selector}.${verifier}`,
          ...(this.config.baseUrl
            ? { url: buildTokenUrl(this.config.baseUrl, { token: `${selector}.${verifier}` }) }
            : {}),
          expiresAt,
          ...(options?.correlationId ? { correlationId: options.correlationId } : {})
        },
        user.id,
        user.email
      ).catch(() => {
        // deliverToken catches and logs all errors; this suppresses any unhandled rejection.
      });
    } catch (err: unknown) {
      this.logger.error(
        "Recovery issue exception",
        err,
        { userId: user.id },
        options?.correlationId
      );
      this.logger.audit({
        type: "PASSWORD_RECOVERY_FAILURE",
        userId: user.id,
        email: user.email,
        metadata: { reason: "Internal error" },
        correlationId: options?.correlationId
      });
    }
  }

  /**
   * Hand the token to the application, containing anything the callback does wrong.
   *
   * The token is already stored, so a delivery failure is reported and left at that: the
   * caller still gets the standard response, and the user simply never receives a message.
   */
  private async deliverToken(
    delivery: RecoveryDelivery,
    userId: string,
    email: string
  ): Promise<void> {
    try {
      await this.config.deliver(delivery);
    } catch {
      // Never forward the callback's error — it may contain the token or URL.
      // Log a fixed message so the diagnostic sink cannot surface secret material.
      this.logger.error(
        "Recovery delivery failed",
        new Error("delivery callback threw"),
        { userId },
        delivery.correlationId
      );
      this.logger.audit({
        type: "PASSWORD_RECOVERY_FAILURE",
        userId,
        email,
        metadata: { reason: "Recovery delivery failed" },
        correlationId: delivery.correlationId
      });
    }
  }

  private rejectToken(
    reason: string,
    options?: { correlationId?: string },
    userId?: string
  ): AuthResult<ConfirmRecoveryResult> {
    this.logger.audit({
      type: "PASSWORD_RECOVERY_FAILURE",
      ...(userId ? { userId } : {}),
      metadata: { reason },
      correlationId: options?.correlationId
    });

    return {
      success: false,
      data: undefined,
      message: INVALID_TOKEN_MESSAGE,
      httpCode: 400
    };
  }

  /**
   * Finish recovery: verify the token, apply the password policy, then replace the password.
   *
   * The order is deliberate. The policy runs *before* the token is spent, so a password
   * rejected as weak leaves the token usable and the user can try again with a better one.
   * The hash is computed before the token is spent too, keeping the slow work outside the
   * window in which two concurrent requests race.
   */
  async confirm(
    token: string,
    newPassword: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ): Promise<AuthResult<ConfirmRecoveryResult>> {
    try {
      const parsed = parseActionToken(token);
      if (!parsed) {
        return this.rejectToken("Malformed token", options);
      }

      const record = await this.actionTokens.findBySelector(parsed.selector, PURPOSE);

      if (!record || record.usedAt || record.expiresAt.getTime() < Date.now()) {
        const reason = !record
          ? "Token not found"
          : record.usedAt
            ? "Token already used"
            : "Token expired";

        return this.rejectToken(reason, options, record?.userId);
      }

      // Finding the row proves nothing: only the hash of the secret half was stored.
      const match = await this.crypto.verifyToken(
        `${PURPOSE}:${parsed.verifier}`,
        record.tokenHash
      );
      if (!match) {
        return this.rejectToken("Token mismatch", options, record.userId);
      }

      const blockReason = await this.recoveryBlockReason(record.userId);
      if (blockReason) {
        // Denied before consuming, so the token is left untouched, and answered with the
        // same response as a bad token so nothing about the account's status is revealed.
        return this.rejectToken(blockReason, options, record.userId);
      }

      const user = await this.users.findById(record.userId);
      if (!user) {
        return this.rejectToken("User not found", options, record.userId);
      }

      const policy = await checkNewPassword(
        newPassword,
        {
          email: user.email,
          username: user.username,
          blockedPasswords: options?.blockedPasswords,
          pwnedPasswordFailClosed: options?.pwnedPasswordFailClosed
        },
        this.logger
      );

      if (!policy.ok) {
        // The token is deliberately left unspent so the user can retry with a better
        // password rather than having to request a new message.
        const failure = RECOVERY_POLICY_FAILURES[policy.code];
        this.logger.audit({
          type: "PASSWORD_RECOVERY_FAILURE",
          userId: user.id,
          metadata: { reason: failure.reason },
          correlationId: options?.correlationId
        });

        return {
          success: false,
          data: undefined,
          message: failure.message,
          httpCode: failure.httpCode
        };
      }

      if (policy.breachCheckError) {
        this.logger.warn(
          "PwnedPassword check failed (system is fail-open). Proceeding with recovery.",
          { userId: user.id, error: policy.breachCheckError.message },
          options?.correlationId
        );
      }

      const newHash = await this.crypto.hashPassword(newPassword);

      // Consume the token, revoke magic links, write the new password and retire the user's
      // other tokens in one database transaction (PostgreSQL) or serialized sequence
      // (MongoDB). This closes the race where a new token could be issued and a second
      // confirm land after the first consume but before the first password write.
      const commit = await this.actionTokens.commitRecovery({
        selector: parsed.selector,
        purpose: PURPOSE,
        userId: user.id,
        passwordHash: newHash
      });

      if (!commit.ok) {
        if (commit.reason === "already_used") {
          return this.rejectToken("Token already used (race)", options, user.id);
        }

        if (commit.reason === "password_update_failed") {
          this.logger.error(
            "Password update failed during recovery",
            new Error("Database update returned false"),
            { userId: user.id },
            options?.correlationId
          );
          this.logger.audit({
            type: "PASSWORD_RECOVERY_FAILURE",
            userId: user.id,
            metadata: { reason: "Password update failed" },
            correlationId: options?.correlationId
          });
          return {
            success: false,
            data: undefined,
            message: "Failed to update password",
            httpCode: 500
          };
        }

        // revocation_failed — every adapter leaves the password unchanged when links cannot
        // be revoked, so a new password is never in force alongside live magic links.
        this.logger.audit({
          type: "PASSWORD_RECOVERY_FAILURE",
          userId: user.id,
          metadata: { reason: "Magic links could not be revoked" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message:
            "Could not revoke existing magic links, so the password was not changed. Please try again.",
          httpCode: 500
        };
      }

      const { magicLinksInvalidated } = commit;

      if (magicLinksInvalidated) {
        this.logger.audit({
          type: "SESSION_INVALIDATION",
          userId: user.id,
          metadata: { reason: "Password recovered" },
          correlationId: options?.correlationId
        });
      }

      this.logger.audit({
        type: "PASSWORD_RECOVERY_COMPLETED",
        userId: user.id,
        metadata: { magicLinksInvalidated },
        correlationId: options?.correlationId
      });

      return {
        success: true,
        data: { userId: user.id, magicLinksInvalidated },
        message: "Password updated successfully",
        httpCode: 200
      };
    } catch (err: unknown) {
      // Unlike signup, the error text is not echoed to the caller: this endpoint is reached
      // with an attacker-supplied token, so internals stay in diagnostics.
      this.logger.error("Recovery confirm exception", err, undefined, options?.correlationId);
      this.logger.audit({
        type: "PASSWORD_RECOVERY_FAILURE",
        metadata: { reason: "Internal error" },
        correlationId: options?.correlationId
      });

      return {
        success: false,
        data: undefined,
        message: "Failed to complete password recovery",
        httpCode: 500
      };
    }
  }
}
