export { createAuthManager } from "./core/auth.manager";
export {
  // Result Types
  AuthResult,
  LoginResult,
  SignupResult,
  ChangePasswordResult,
  RequestMagicLinkResult,
  VerifyMagicLinkResult,
  ConsumeMagicLinkResult,
  RequestRecoveryResult,
  ConfirmRecoveryResult,
  RequestEmailVerificationResult,
  ConfirmEmailVerificationResult
} from "./types/index";

export type {
  RecoveryDelivery,
  RecoveryOptions,
  EmailVerificationDelivery,
  EmailVerificationOptions,
  VerifiedEmailRequirement
} from "./core/types";

export { MongoAdapter } from "./infra/databases/mongo/adapter";
export { PostgresAdapter } from "./infra/databases/postgresql/adapter";
export { ICryptoAdapter } from "./infra/security/types";
export { BcryptAdapter } from "./infra/security/bcrypt.adapter";
export { SecurityAuditLogger as ConsoleAuditLogger } from "./infra/security/security-audit-logger";
export { AUTH_AUDIT_EVENTS, AUTH_AUDIT_EVENT_VERSION } from "./infra/audit/events";
export type {
  AuthAuditEvent,
  AuthAuditEventType,
  AuthAuditEventCategory,
  AuthAuditOutcome,
  AuthAuditMetadataValue
} from "./infra/audit/events";
export type {
  AuditSink,
  AuditSinkFunction,
  AuditSinkObject,
  AuditLoggerSink,
  AuditSinkErrorHandler
} from "./infra/audit/auditor";
export type { SafeUser, UserId, AccountStatus, ActionTokenPurpose } from "./repositories/contracts";
