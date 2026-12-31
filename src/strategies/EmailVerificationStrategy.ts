import { BcryptAdapter } from "../infra/security/bcrypt.adapter";
import { IAuditLogger } from "../infra/security/types";
import {
  EmailVerificationService,
  MAX_EMAIL_VERIFICATION_TTL_MINUTES,
  MIN_EMAIL_VERIFICATION_TTL_MINUTES,
  normalizeRedirectUrl
} from "../services/email-verification.service";
import { AuthDB } from "../repositories/contracts";
import { AuthOptions, AuthType, IAuthMethods, VerifiedEmailRequirement } from "../core/types";
import { IAuthStrategy, Mutable, StrategyContext } from "./types";

const PREFIX = "[Auth:EmailVerificationStrategy]";

const REQUIREMENTS: readonly VerifiedEmailRequirement[] = ["login", "magicLink", "recovery"];

/**
 * Check the email verification options and build the one service the manager shares.
 * Built before any strategy registers, because signup (credentials) uses it too.
 */
export function buildEmailVerificationService(
  db: AuthDB,
  options: AuthOptions<AuthType>,
  logger: IAuditLogger
): EmailVerificationService {
  const config = options.emailVerification;

  if (!options.accountSecurity || !db.accountSecurityRepo) {
    throw new Error(
      `${PREFIX} Email verification records its result in account identity state, so it ` +
        "requires 'accountSecurity: true' and an account security store."
    );
  }

  if (!db.actionTokenRepo) {
    throw new Error(
      `${PREFIX} Email verification is enabled but the adapter did not provide an action ` +
        "token repository. The built-in MongoDB adapter requires 'actionTokenCollectionName' " +
        "(PostgreSQL defaults to 'action_tokens'); a custom adapter must return " +
        "'actionTokenRepo' from connect()."
    );
  }

  if (!config || typeof config.deliver !== "function") {
    throw new Error(
      `${PREFIX} Email verification requires 'emailVerification.deliver' to be a function. ` +
        "It receives { userId, email, token, url, redirectUrl, expiresAt } and should enqueue " +
        "the verification message."
    );
  }

  const ttl = config.tokenTtlMinutes;
  if (
    ttl !== undefined &&
    (!Number.isInteger(ttl) ||
      ttl < MIN_EMAIL_VERIFICATION_TTL_MINUTES ||
      ttl > MAX_EMAIL_VERIFICATION_TTL_MINUTES)
  ) {
    throw new Error(
      `${PREFIX} 'emailVerification.tokenTtlMinutes' must be a whole number of minutes ` +
        `between ${MIN_EMAIL_VERIFICATION_TTL_MINUTES} and ${MAX_EMAIL_VERIFICATION_TTL_MINUTES}.`
    );
  }

  if (config.baseUrl !== undefined && normalizeRedirectUrl(config.baseUrl) === null) {
    throw new Error(
      `${PREFIX} 'emailVerification.baseUrl' must be an absolute http(s) URL without credentials.`
    );
  }

  const allowedRedirectUrls: string[] = [];
  for (const entry of config.allowedRedirectUrls ?? []) {
    const normalized = normalizeRedirectUrl(entry);
    if (!normalized) {
      throw new Error(
        `${PREFIX} Every 'emailVerification.allowedRedirectUrls' entry must be an absolute ` +
          `http(s) URL without credentials; '${String(entry)}' is not.`
      );
    }
    allowedRedirectUrls.push(normalized);
  }

  for (const flow of config.requireVerifiedEmailFor ?? []) {
    if (!REQUIREMENTS.includes(flow)) {
      throw new Error(
        `${PREFIX} 'emailVerification.requireVerifiedEmailFor' accepts only ` +
          `${REQUIREMENTS.map((value) => `'${value}'`).join(", ")}; got '${String(flow)}'.`
      );
    }
  }

  return new EmailVerificationService(
    db.userRepo,
    db.actionTokenRepo,
    db.accountSecurityRepo,
    options.cryptoAdapter || new BcryptAdapter(),
    logger,
    {
      deliver: config.deliver,
      baseUrl: config.baseUrl,
      allowedRedirectUrls,
      tokenTtlMinutes: config.tokenTtlMinutes
    }
  );
}

export class EmailVerificationAuthStrategy implements IAuthStrategy {
  register(
    target: Mutable<Partial<IAuthMethods>>,
    _db: AuthDB,
    _options: AuthOptions<AuthType>,
    _logger: IAuditLogger,
    context?: StrategyContext
  ): void {
    const service = context?.emailVerification;
    if (!service) {
      throw new Error(`${PREFIX} The email verification service was not built.`);
    }

    target.emailVerification = {
      request: (
        email: string,
        optionsOverride?: { redirectUrl?: string; correlationId?: string }
      ) => service.request(email, optionsOverride),
      confirm: (token: string, optionsOverride?: { correlationId?: string }) =>
        service.confirm(token, optionsOverride)
    };
  }
}
