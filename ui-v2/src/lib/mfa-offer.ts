import type { MeResponse } from './api';

/**
 * The two-factor onboarding offer.
 *
 * An account without 2FA is offered the setup ONCE per sign-in. It is not
 * offered to an account that already has 2FA, that declined the prompt, or
 * that is still in the forced password change (one modal at a time).
 */

/** The sessionStorage key the classic console used for the same flag. */
export const MFA_OFFERED_SESSION_KEY = 'fwmon:mfa-wizard-offered';

export function shouldOfferMfa(
  me: Pick<MeResponse, 'totp_enabled' | 'mfa_prompt_dismissed' | 'must_change_password'> | null | undefined,
  alreadyOffered: boolean,
): boolean {
  if (!me) return false;
  if (me.totp_enabled || me.mfa_prompt_dismissed || me.must_change_password) return false;
  return !alreadyOffered;
}

export function mfaAlreadyOffered(): boolean {
  try {
    return sessionStorage.getItem(MFA_OFFERED_SESSION_KEY) !== null;
  } catch {
    // Storage blocked: offering on every load would be a nag, so do not.
    return true;
  }
}

export function markMfaOffered(): void {
  try {
    sessionStorage.setItem(MFA_OFFERED_SESSION_KEY, '1');
  } catch {
    // nothing to remember it in
  }
}
