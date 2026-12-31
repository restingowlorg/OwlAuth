import { IAuditLogger, ICryptoAdapter } from "../infra/security/types";
import {
  UserRepository,
  MagicLinkRepository,
  AccountSecurityRepository,
  AccountSecurityRecordExistsError,
  CreateUserInput,
  SafeUser,
  DuplicateUserError
} from "../repositories/contracts";
import { isAuthenticationPermitted } from "../utils/account-status";
import { isVerifiedEmailRequired } from "../utils/email-verification-policy";
import { VerifiedEmailRequirement } from "../core/types";
import {
  MAX_PASSWORD_LENGTH,
  PasswordPolicyFailure,
  checkNewPassword
} from "../utils/password-policy";
import { AuthResult, LoginResult, SignupResult, ChangePasswordResult } from "../types";

/** The audit reason and caller response for one shared password-policy verdict. */
type PolicyResponse = { reason: string; message: string; httpCode: number };

// The policy is shared; the wording is not. Each flow keeps the exact reason and message it
// used before the checks moved into `checkNewPassword`.
const SIGNUP_POLICY_FAILURES: Record<PasswordPolicyFailure, PolicyResponse> = {
  too_long: {
    reason: "Password exceeds maximum length",
    message: "Password must be 72 characters or less.",
    httpCode: 400
  },
  blocked: {
    reason: "Password contains blocked keywords",
    message: "Password cannot contain username, email, or blocked words",
    httpCode: 400
  },
  weak: { reason: "Password too weak", message: "Password too weak.", httpCode: 400 },
  breached: {
    reason: "Password found in data breach",
    message: "Password found in data breach.",
    httpCode: 400
  },
  check_unavailable: {
    reason: "Breached password check failed (Fail-Closed)",
    message: "Security check unavailable. Please try again later.",
    httpCode: 503
  }
};

const PASSWORD_CHANGE_POLICY_FAILURES: Record<PasswordPolicyFailure, PolicyResponse> = {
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

/** How signup and login take part in email verification. Absent means not at all. */
export type AuthServiceEmailVerification = {
  /** Flows refused for an unverified email; only `"login"` matters here. */
  requireVerifiedEmailFor: readonly VerifiedEmailRequirement[];
  /** When true, signup provisions `pending_email_verification` and sends a token. */
  requireOnSignup: boolean;
  /** Sends a token to a newly created account, after signup has responded. */
  issueForNewAccount?: (user: SafeUser, correlationId?: string) => void;
};

export class AuthService {
  constructor(
    private readonly users: UserRepository,
    private readonly crypto: ICryptoAdapter,
    private readonly logger: IAuditLogger,
    private readonly usernameValidator?: (username: string) => boolean,
    private readonly magicLinks?: MagicLinkRepository,
    private readonly accountSecurity?: AccountSecurityRepository,
    private readonly emailVerification?: AuthServiceEmailVerification
  ) {}

  /** The status a new account is provisioned with. */
  private initialStatus(): "active" | "pending_email_verification" {
    return this.emailVerification?.requireOnSignup ? "pending_email_verification" : "active";
  }

  /** Queue a verification token for a newly provisioned account, when signup requires it. */
  private sendVerificationIfRequired(user: SafeUser, correlationId?: string): void {
    if (!this.emailVerification?.requireOnSignup) return;
    this.emailVerification.issueForNewAccount?.(user, correlationId);
  }

  /**
   * Complete provisioning when a duplicate signup is a genuine retry of one that failed.
   *
   * Requires proof of ownership. Email and username are identifiers, not secrets, so a
   * matching pair shows only that the caller knows who the account belongs to — anyone able
   * to guess both could otherwise make an unprovisioned account reachable. The supplied
   * password must verify against the stored hash, which only the person who created the
   * account can produce. It is never stored or updated here; the original password stands.
   *
   * The verification runs before the identity comparison so a duplicate signup costs the
   * same regardless of which field collided, leaving no timing signal for whether both
   * belong to one account. The caller returns the same generic 409 either way.
   *
   * Either duplicate check can be the one that fires, so both call this — the username check
   * runs first, and a real retry repeats both fields.
   */
  private async completeProvisioningForRetry(
    existing: SafeUser,
    email: string,
    username: string,
    password: string,
    options?: { correlationId?: string }
  ): Promise<boolean> {
    // Consumers with the feature off must not pay for a password verification here.
    if (!this.accountSecurity) return false;

    const withPassword = await this.users.findWithPasswordById(existing.id);
    const ownsAccount = withPassword
      ? await this.crypto.verifyPassword(password, withPassword.password)
      : false;

    if (existing.email !== email || existing.username !== username) return false;
    if (!ownsAccount) return false;

    const provisioned = await this.completeProvisioning(existing.id, options?.correlationId);
    if (provisioned) this.sendVerificationIfRequired(existing, options?.correlationId);
    return provisioned;
  }

  /**
   * Finish provisioning an account whose state record was never written.
   *
   * Idempotent and best-effort: an account that already has a record is left untouched, and
   * a failure here is logged rather than thrown, because the caller's own outcome does not
   * depend on it. Nothing is made reachable that should not be — an unprovisioned account
   * cannot authenticate, so completing it only restores the state signup intended.
   *
   * Note this means deleting a record is **not** a way to suspend an account: the next
   * signup attempt for that address would recreate it as `active`. Set `status` to
   * `disabled` instead, which this leaves untouched.
   */
  private async completeProvisioning(userId: string, correlationId?: string): Promise<boolean> {
    if (!this.accountSecurity) return false;

    try {
      const existing = await this.accountSecurity.findByUserId(userId);
      if (existing) return false;

      await this.accountSecurity.create({
        userId,
        status: this.initialStatus(),
        emailVerifiedAt: null
      });

      return true;
    } catch (err) {
      // A concurrent retry winning the race is the outcome this wanted, not a failure.
      if (err instanceof AccountSecurityRecordExistsError) return false;

      this.logger.error(
        "Failed to complete account provisioning on signup retry",
        err,
        { userId },
        correlationId
      );
      return false;
    }
  }

  async signup(
    email: string,
    username: string,
    password: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ): Promise<AuthResult<SignupResult>> {
    try {
      // Basic validation
      if (!email || !username || !password) {
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { reason: "Missing required fields" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Email, username, and password are required.",
          httpCode: 400
        };
      }

      // Length is checked here as well as inside the shared policy below, so an over-long
      // password is still reported ahead of an invalid username, as it was before these
      // checks moved out.
      if (password.length > MAX_PASSWORD_LENGTH) {
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { username, reason: SIGNUP_POLICY_FAILURES.too_long.reason },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: SIGNUP_POLICY_FAILURES.too_long.message,
          httpCode: SIGNUP_POLICY_FAILURES.too_long.httpCode
        };
      }

      const isValidUsername = this.usernameValidator
        ? this.usernameValidator(username)
        : /^[a-zA-Z0-9_]{3,20}$/.test(username);

      if (!isValidUsername) {
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { username, reason: "Invalid username format" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Invalid username format.",
          httpCode: 400
        };
      }

      // Blocked terms, strength and breach status, in that order.
      const policy = await checkNewPassword(
        password,
        {
          email,
          username,
          blockedPasswords: options?.blockedPasswords,
          pwnedPasswordFailClosed: options?.pwnedPasswordFailClosed
        },
        this.logger
      );

      if (!policy.ok) {
        const failure = SIGNUP_POLICY_FAILURES[policy.code];
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { username, reason: failure.reason },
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
          "PwnedPassword check failed (system is fail-open). Proceeding with signup.",
          { email, error: policy.breachCheckError.message },
          options?.correlationId
        );
      }

      // Username uniqueness
      if (this.users.findByUsername) {
        const existingUser = await this.users.findByUsername(username);
        if (existingUser) {
          // Reported on the one failure event rather than a separate SIGNUP, which would
          // put a success and a failure for the same request in the audit trail.
          const provisioned = await this.completeProvisioningForRetry(
            existingUser,
            email,
            username,
            password,
            options
          );

          this.logger.audit({
            type: "SIGNUP_FAILURE",
            userId: existingUser.id,
            email,
            metadata: {
              username,
              reason: "Username already taken",
              ...(provisioned ? { provisioningCompleted: true } : {})
            },
            correlationId: options?.correlationId
          });
          return {
            success: false,
            data: undefined,
            message: "Unable to create account.",
            httpCode: 409
          };
        }
      }

      // Email uniqueness
      const existingEmail = await this.users.findByEmail(email);
      if (existingEmail) {
        const provisioned = await this.completeProvisioningForRetry(
          existingEmail,
          email,
          username,
          password,
          options
        );

        this.logger.audit({
          type: "SIGNUP_FAILURE",
          userId: existingEmail.id,
          email,
          metadata: {
            username,
            reason: "Email already registered",
            ...(provisioned ? { provisioningCompleted: true } : {})
          },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Unable to create account.",
          httpCode: 409
        };
      }

      // Hash password and create user
      const passwordHash = await this.crypto.hashPassword(password);
      const input: CreateUserInput = { email, username, passwordHash };
      const user = await this.users.create(input);

      if (!user) {
        this.logger.error(
          "Signup failed",
          new Error("User creation returned null"),
          { email },
          options?.correlationId
        );
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { username, reason: "User creation failed" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Failed to create user",
          httpCode: 500
        };
      }

      // Provision the initial account state when the feature is enabled.
      //
      // The user row is already committed and cannot be rolled back from here, but it is
      // not reachable: with the feature on, authentication requires a durable state record,
      // so an account whose provisioning did not finish cannot be used. The absence of the
      // record is itself the provisioning marker. Signup reports the failure, and a retry
      // completes provisioning rather than being refused as a duplicate.
      if (this.accountSecurity) {
        try {
          const provisioned = await this.accountSecurity.create({
            userId: user.id,
            status: this.initialStatus(),
            emailVerifiedAt: null
          });

          // A repository that resolves without a record has not durably stored anything,
          // so treat it the same as a thrown failure rather than reporting success.
          if (!provisioned) {
            throw new Error("Account security create returned no record");
          }
        } catch (err) {
          // A record already present for this user means provisioning is done, however it
          // got there, so the account is reachable and the signup succeeded.
          if (!(err instanceof AccountSecurityRecordExistsError)) {
            this.logger.error(
              "Failed to provision account security record after signup. The account cannot " +
                "authenticate until provisioning completes; retrying signup will finish it.",
              err,
              { userId: user.id },
              options?.correlationId
            );
            this.logger.audit({
              type: "SIGNUP_FAILURE",
              userId: user.id,
              email,
              metadata: { username, reason: "Account provisioning failed" },
              correlationId: options?.correlationId
            });
            return {
              success: false,
              data: undefined,
              message: "Unable to create account. Please try again.",
              httpCode: 500
            };
          }
        }
      }

      this.logger.audit({
        type: "SIGNUP",
        userId: user.id,
        email: user.email,
        correlationId: options?.correlationId
      });

      this.sendVerificationIfRequired(user, options?.correlationId);

      return {
        success: true,
        data: {
          user: {
            id: user.id,
            email: user.email,
            username: user.username
          }
        },
        message: "User signed up",
        httpCode: 201
      };
    } catch (err) {
      if (err instanceof DuplicateUserError) {
        this.logger.audit({
          type: "SIGNUP_FAILURE",
          email,
          metadata: { username, reason: "Duplicate user rejected by datastore" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Unable to create account.",
          httpCode: 409
        };
      }

      const message = err instanceof Error ? err.message : "Unknown error";
      this.logger.error("Signup exception", err, { email }, options?.correlationId);
      // A fixed reason: the error message may carry internals and is kept to diagnostics.
      this.logger.audit({
        type: "SIGNUP_FAILURE",
        email,
        metadata: { username, reason: "Internal error" },
        correlationId: options?.correlationId
      });
      return {
        success: false,
        data: undefined,
        message: "Signup failed: " + message,
        httpCode: 500
      };
    }
  }

  async login(
    email: string,
    password: string,
    options?: { correlationId?: string }
  ): Promise<AuthResult<LoginResult>> {
    try {
      // -------------------- Input Validation --------------------
      if (!email || !password) {
        this.logger.audit({
          type: "LOGIN_FAILURE",
          email,
          metadata: { reason: "Missing required fields" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Email and password are required.",
          httpCode: 400
        };
      }

      // -------------------- Find User --------------------
      const user = await this.users.findWithPasswordByEmail(email);
      if (!user) {
        this.logger.audit({
          type: "LOGIN_FAILURE",
          email,
          metadata: { reason: "User not found" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Invalid credentials.",
          httpCode: 401
        };
      }

      // -------------------- Verify Password --------------------
      const valid = await this.crypto.verifyPassword(password, user.password);
      if (!valid) {
        this.logger.audit({
          type: "LOGIN_FAILURE",
          email,
          metadata: { reason: "Invalid password" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Invalid credentials.",
          httpCode: 401
        };
      }

      // -------------------- Account State Policy --------------------
      // Checked after password verification and answered with the same generic response as a
      // bad password, so the endpoint cannot be used to discover which accounts are disabled.
      if (this.accountSecurity) {
        const accountState = await this.accountSecurity.findByUserId(user.id);

        // Authentication requires a durable state record. An absent record means the
        // account was never provisioned — a signup that did not finish, or a user the
        // migration backfill missed — and an unrecognised status means the stored value
        // cannot be trusted. Both deny.
        if (!accountState) {
          this.logger.warn(
            "Denied authentication for an account with no security record. Run the account " +
              "security backfill if this account predates the feature.",
            { userId: user.id },
            options?.correlationId
          );
        }

        if (!accountState || !isAuthenticationPermitted(accountState.status)) {
          this.logger.audit({
            type: "LOGIN_FAILURE",
            userId: user.id,
            email,
            metadata: accountState
              ? {
                  reason: "Account status does not permit authentication",
                  status: accountState.status
                }
              : { reason: "Account has no security record (not provisioned)" },
            correlationId: options?.correlationId
          });
          return {
            success: false,
            data: undefined,
            message: "Invalid credentials.",
            httpCode: 401
          };
        }

        // Reached only with the right password and a status that permits authentication, so
        // only someone who already knows the password learns the address is unverified.
        if (
          isVerifiedEmailRequired(
            "login",
            accountState,
            this.emailVerification?.requireVerifiedEmailFor ?? []
          )
        ) {
          this.logger.audit({
            type: "LOGIN_FAILURE",
            userId: user.id,
            email,
            metadata: { reason: "Email not verified" },
            correlationId: options?.correlationId
          });
          return {
            success: false,
            data: undefined,
            message: "Email address not verified.",
            httpCode: 403
          };
        }
      }

      // -------------------- Return Safe Response --------------------
      this.logger.audit({
        type: "LOGIN_SUCCESS",
        userId: user.id,
        email,
        metadata: { method: "password" },
        correlationId: options?.correlationId
      });

      return {
        success: true,
        data: {
          user: {
            id: user.id,
            email: user.email,
            username: user.username
          }
        },
        message: "User logged in",
        httpCode: 200
      };
    } catch (err) {
      this.logger.error("Login exception", err, { email }, options?.correlationId);
      this.logger.audit({
        type: "LOGIN_FAILURE",
        email,
        metadata: { reason: "Internal error" },
        correlationId: options?.correlationId
      });
      return {
        success: false,
        data: undefined,
        message: "Login failed : Unknown error",
        httpCode: 500
      };
    }
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    options?: {
      blockedPasswords?: string[];
      pwnedPasswordFailClosed?: boolean;
      correlationId?: string;
    }
  ): Promise<AuthResult<ChangePasswordResult>> {
    try {
      // Fetch user
      const user = await this.users.findWithPasswordById(userId);
      if (!user) {
        this.logger.audit({
          type: "PASSWORD_CHANGE_FAILURE",
          userId,
          metadata: { reason: "User not found" },
          correlationId: options?.correlationId
        });
        return { success: false, data: undefined, message: "User not found", httpCode: 404 };
      }

      // Verify current password
      const valid = await this.crypto.verifyPassword(currentPassword, user.password);
      if (!valid) {
        this.logger.audit({
          type: "PASSWORD_CHANGE_FAILURE",
          userId: user.id,
          metadata: { reason: "Current password incorrect" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "Current password incorrect",
          httpCode: 401
        };
      }

      // An account that may not authenticate may not rotate its own credentials either.
      // Checked after the current password, and answered with the same response, so this
      // cannot be used to discover which accounts are suspended.
      if (this.accountSecurity) {
        const accountState = await this.accountSecurity.findByUserId(user.id);

        if (!accountState || !isAuthenticationPermitted(accountState.status)) {
          this.logger.audit({
            type: "PASSWORD_CHANGE_FAILURE",
            userId: user.id,
            metadata: {
              reason: accountState
                ? "Account status does not permit authentication"
                : "Account has no security record (not provisioned)"
            },
            correlationId: options?.correlationId
          });
          return {
            success: false,
            data: undefined,
            message: "Current password incorrect",
            httpCode: 401
          };
        }
      }

      if (currentPassword === newPassword) {
        this.logger.audit({
          type: "PASSWORD_CHANGE_FAILURE",
          userId: user.id,
          metadata: { reason: "New password is the same as current password" },
          correlationId: options?.correlationId
        });
        return {
          success: false,
          data: undefined,
          message: "New password must be different from current password.",
          httpCode: 400
        };
      }

      // Length, blocked terms, strength and breach status, in that order.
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
        const failure = PASSWORD_CHANGE_POLICY_FAILURES[policy.code];
        this.logger.audit({
          type: "PASSWORD_CHANGE_FAILURE",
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
          "PwnedPassword check failed (system is fail-open). Proceeding with password change.",
          { userId, error: policy.breachCheckError.message },
          options?.correlationId
        );
      }

      // Hash new password and update
      const newHash = await this.crypto.hashPassword(newPassword);
      const updated = await this.users.updatePassword(userId, newHash);

      if (!updated) {
        this.logger.error(
          "Password update failed",
          new Error("Database update returned false"),
          undefined,
          options?.correlationId
        );
        this.logger.audit({
          type: "PASSWORD_CHANGE_FAILURE",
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

      // Invalidate all existing magic link tokens for this user
      let tokensInvalidated = false;
      if (this.magicLinks) {
        try {
          tokensInvalidated = await this.magicLinks.invalidateByUserId(userId);
          if (tokensInvalidated) {
            this.logger.audit({
              type: "SESSION_INVALIDATION",
              userId: user.id,
              metadata: { reason: "Password changed" },
              correlationId: options?.correlationId
            });
          } else {
            this.logger.warn(
              "Token invalidation returned false after password change. Tokens may not have been invalidated.",
              { userId },
              options?.correlationId
            );
          }
        } catch (err) {
          this.logger.warn(
            "Failed to invalidate tokens after password change. Proceeding without invalidation.",
            { userId, error: err instanceof Error ? err.message : "Unknown error" },
            options?.correlationId
          );
        }
      }

      this.logger.audit({
        type: "PASSWORD_CHANGE",
        userId: user.id,
        metadata: { magicLinksInvalidated: tokensInvalidated },
        correlationId: options?.correlationId
      });

      return {
        success: true,
        message: "Password updated successfully",
        data: {
          user: {
            id: user.id,
            email: user.email,
            username: user.username
          },
          tokensInvalidated
        },
        httpCode: 200
      };
    } catch (err) {
      this.logger.error("Password change exception", err, undefined, options?.correlationId);
      this.logger.audit({
        type: "PASSWORD_CHANGE_FAILURE",
        userId,
        metadata: { reason: "Internal error" },
        correlationId: options?.correlationId
      });
      return {
        success: false,
        data: undefined,
        message: "Password change failed",
        httpCode: 500
      };
    }
  }
}
