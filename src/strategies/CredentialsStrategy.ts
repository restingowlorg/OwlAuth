import { BcryptAdapter } from "../infra/security/bcrypt.adapter";
import { IAuditLogger } from "../infra/security/types";
import { AuthService } from "../services/auth.service";
import { AuthDB } from "../repositories/contracts";
import { AuthOptions, AuthType, IAuthMethods } from "../core/types";
import { IAuthStrategy, Mutable, StrategyContext } from "./types";

export class CredentialsAuthStrategy implements IAuthStrategy {
  register(
    target: Mutable<Partial<IAuthMethods>>,
    db: AuthDB,
    options: AuthOptions<AuthType>,
    logger: IAuditLogger,
    context?: StrategyContext
  ): void {
    const cryptoAdapter = options.cryptoAdapter || new BcryptAdapter();

    // Enforcement follows the option, not the mere presence of a repository. A custom
    // adapter that returns one while the feature is disabled must not switch policy on.
    const accountSecurityRepo = options.accountSecurity ? db.accountSecurityRepo : undefined;

    const service = new AuthService(
      db.userRepo,
      cryptoAdapter,
      logger,
      options.usernameValidator,
      db.magicLinkRepo,
      accountSecurityRepo,
      accountSecurityRepo && context
        ? {
            requireVerifiedEmailFor: context.requireVerifiedEmailFor,
            requireOnSignup: context.requireOnSignup,
            issueForNewAccount: context.emailVerification
              ? (user, correlationId) =>
                  context.emailVerification?.issueForNewAccount(user, correlationId)
              : undefined
          }
        : undefined
    );

    target.credentials = {
      signup: (
        email: string,
        username: string,
        password: string,
        optionsOverride?: {
          blockedPasswords?: string[];
          pwnedPasswordFailClosed?: boolean;
          correlationId?: string;
        }
      ) =>
        service.signup(email, username, password, {
          blockedPasswords: optionsOverride?.blockedPasswords ?? options.blockedPasswords,
          pwnedPasswordFailClosed:
            optionsOverride?.pwnedPasswordFailClosed ?? options.pwnedPasswordFailClosed,
          correlationId: optionsOverride?.correlationId
        }),

      login: (email: string, password: string, optionsOverride?: { correlationId?: string }) =>
        service.login(email, password, optionsOverride),

      changePassword: (
        userId: string,
        currentPass: string,
        newPass: string,
        optionsOverride?: {
          blockedPasswords?: string[];
          pwnedPasswordFailClosed?: boolean;
          correlationId?: string;
        }
      ) =>
        service.changePassword(userId, currentPass, newPass, {
          blockedPasswords: optionsOverride?.blockedPasswords ?? options.blockedPasswords,
          pwnedPasswordFailClosed:
            optionsOverride?.pwnedPasswordFailClosed ?? options.pwnedPasswordFailClosed,
          correlationId: optionsOverride?.correlationId
        })
    };
  }
}
