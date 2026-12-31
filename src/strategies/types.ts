import { AuthDB } from "../repositories/contracts";
import { AuthOptions, AuthType, IAuthMethods, VerifiedEmailRequirement } from "../core/types";
import { IAuditLogger } from "../infra/security/types";
import { EmailVerificationService } from "../services/email-verification.service";

export type Mutable<T> = {
  -readonly [P in keyof T]: T[P];
};

export interface IAuthStrategy {
  register(
    target: Mutable<Partial<IAuthMethods>>,
    db: AuthDB,
    options: AuthOptions<AuthType>,
    logger: IAuditLogger,
    context?: StrategyContext
  ): void;
}

/** What `initAuthServices` builds once and shares between strategies. */
export type StrategyContext = {
  /** Present when `"emailVerification"` is enabled. Signup uses it as well as its own methods. */
  emailVerification?: EmailVerificationService;
  /** Flows that refuse an unverified email. Empty unless the policy is configured. */
  requireVerifiedEmailFor: readonly VerifiedEmailRequirement[];
  /** Whether signup creates pending accounts and sends a token. */
  requireOnSignup: boolean;
};
