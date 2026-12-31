import { AuthAuditor } from "../infra/audit/auditor";
import { AuthDB } from "../repositories/contracts";
import { CredentialsAuthStrategy } from "../strategies/CredentialsStrategy";
import { MagicLinkAuthStrategy } from "../strategies/MagicLinkStrategy";
import { RecoveryAuthStrategy } from "../strategies/RecoveryStrategy";
import {
  EmailVerificationAuthStrategy,
  buildEmailVerificationService
} from "../strategies/EmailVerificationStrategy";
import { IAuthStrategy, Mutable, StrategyContext } from "../strategies/types";
import { AuthOptions, AuthType, IAuthMethods } from "./types";
import { zxcvbnOptions } from "@zxcvbn-ts/core";
import * as zxcvbnCommonPackage from "@zxcvbn-ts/language-common";
import * as zxcvbnEnPackage from "@zxcvbn-ts/language-en";

const authStrategies: Record<AuthType, IAuthStrategy> = {
  credentials: new CredentialsAuthStrategy(),
  magicLink: new MagicLinkAuthStrategy(),
  recovery: new RecoveryAuthStrategy(),
  emailVerification: new EmailVerificationAuthStrategy()
};

let isZxcvbnConfigured = false;

function configureZxcvbn(): void {
  if (isZxcvbnConfigured) {
    return;
  }

  zxcvbnOptions.setOptions({
    dictionary: {
      ...zxcvbnCommonPackage.dictionary,
      ...zxcvbnEnPackage.dictionary
    },
    graphs: zxcvbnCommonPackage.adjacencyGraphs
  });

  isZxcvbnConfigured = true;
}

export function initAuthServices(
  db: AuthDB,
  options: AuthOptions<AuthType>
): Partial<IAuthMethods> {
  configureZxcvbn();

  const result: Mutable<Partial<IAuthMethods>> = {};

  const authTypes = options.authTypes ?? ["credentials"];

  // `AuthDB.accountSecurityRepo` is optional so that existing adapters keep working, which
  // means an enabled feature with no repository would otherwise start up and silently
  // enforce nothing. Fail loudly instead: a caller that asked for account policy must not
  // be left believing it is active.
  if (options.accountSecurity && !db.accountSecurityRepo) {
    throw new Error(
      "[Auth:initAuthServices] accountSecurity is enabled but the adapter did not provide an " +
        "account security repository. Built-in adapters require 'accountSecurityTableName' " +
        "(PostgreSQL) or 'accountSecurityCollectionName' (MongoDB); a custom adapter must " +
        "return 'accountSecurityRepo' from connect()."
    );
  }

  // Owned by this manager alone, so its sink and masking keys never leak into another.
  const auditor = new AuthAuditor({
    auditSink: options.auditSink,
    onAuditSinkError: options.onAuditSinkError,
    customMaskingKeys: options.customMaskingKeys
  });

  // A verification policy without the flow would refuse accounts that have no way to
  // become verified, so configuring one without the other is a startup error.
  const emailVerificationEnabled = authTypes.includes("emailVerification");
  if (options.emailVerification && !emailVerificationEnabled) {
    throw new Error(
      "[Auth:initAuthServices] 'emailVerification' options were given but \"emailVerification\" " +
        "is not in authTypes. Add it, or remove the options: a verified-email policy without " +
        "the flow would lock out accounts that cannot verify."
    );
  }

  auditor.info(`Initializing auth services for types: ${authTypes.join(", ")}`);

  const context: StrategyContext = emailVerificationEnabled
    ? {
        emailVerification: buildEmailVerificationService(db, options, auditor),
        requireVerifiedEmailFor: options.emailVerification?.requireVerifiedEmailFor ?? [],
        requireOnSignup: options.emailVerification?.requireOnSignup === true
      }
    : { requireVerifiedEmailFor: [], requireOnSignup: false };

  for (const type of authTypes) {
    const strategy = authStrategies[type];
    if (strategy) {
      strategy.register(result, db, options, auditor, context);
    }
  }

  return result;
}
