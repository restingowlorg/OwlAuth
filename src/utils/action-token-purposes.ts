import { ActionTokenPurpose } from "../repositories/contracts";

/** The auth types that issue action tokens, and the purpose each one uses. */
const PURPOSE_BY_AUTH_TYPE: Readonly<Record<string, ActionTokenPurpose>> = {
  recovery: "password_recovery",
  emailVerification: "email_verification"
};

/**
 * The action token purposes the enabled flows issue. Adapters build and validate the action
 * token store only when this is non-empty, and require the store to permit each of these.
 */
export function enabledActionTokenPurposes(
  authTypes: readonly string[] | undefined
): ActionTokenPurpose[] {
  const purposes = new Set<ActionTokenPurpose>();
  for (const type of authTypes ?? []) {
    const purpose = PURPOSE_BY_AUTH_TYPE[type];
    if (purpose) purposes.add(purpose);
  }
  return [...purposes];
}
