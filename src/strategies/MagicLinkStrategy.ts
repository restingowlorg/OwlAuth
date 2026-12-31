import { BcryptAdapter } from "../infra/security/bcrypt.adapter";
import { IAuditLogger } from "../infra/security/types";
import { MagicLinkService } from "../services/magic-link.service";
import { AuthDB } from "../repositories/contracts";
import { AuthOptions, AuthType, IAuthMethods } from "../core/types";
import { IAuthStrategy, Mutable, StrategyContext } from "./types";

export class MagicLinkAuthStrategy implements IAuthStrategy {
  register(
    target: Mutable<Partial<IAuthMethods>>,
    db: AuthDB,
    options: AuthOptions<AuthType>,
    logger: IAuditLogger,
    context?: StrategyContext
  ): void {
    const cryptoAdapter = options.cryptoAdapter || new BcryptAdapter();
    if (!db.magicLinkRepo) {
      throw new Error("MagicLinkRepository is required for MagicLinkAuthStrategy");
    }
    // Enforcement follows the option, not the mere presence of a repository. A custom
    // adapter that returns one while the feature is disabled must not switch policy on.
    const accountSecurityRepo = options.accountSecurity ? db.accountSecurityRepo : undefined;

    const service = new MagicLinkService(
      db.userRepo,
      db.magicLinkRepo,
      cryptoAdapter,
      logger,
      options.magicLinkBaseUrl,
      accountSecurityRepo,
      context?.requireVerifiedEmailFor.includes("magicLink") ?? false
    );

    target.magicLink = {
      request: (email: string, optionsOverride?: { correlationId?: string }) =>
        service.request(email, optionsOverride),
      verify: (token: string, optionsOverride?: { correlationId?: string }) =>
        service.verify(token, optionsOverride),
      consume: (token: string, optionsOverride?: { correlationId?: string }) =>
        service.consume(token, optionsOverride)
    };
  }
}
