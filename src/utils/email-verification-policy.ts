import { AccountSecurityRecord } from "../repositories/contracts";
import { VerifiedEmailRequirement } from "../core/types";

/**
 * Whether `flow` must refuse this account because its email is unverified.
 *
 * This sits beside the account-status check rather than replacing it: a `disabled` account
 * is refused by that check whatever this returns. Verification is judged by
 * `email_verified_at`, not by status, so an `active` account created before the policy was
 * switched on is refused too until it verifies (or an operator backfills the column).
 */
export function isVerifiedEmailRequired(
  flow: VerifiedEmailRequirement,
  record: Pick<AccountSecurityRecord, "emailVerifiedAt"> | null,
  policy: readonly VerifiedEmailRequirement[]
): boolean {
  if (!policy.includes(flow)) return false;
  return !record?.emailVerifiedAt;
}
