import { describe, expect, it } from 'vitest';
import { shouldOfferMfa } from './mfa-offer';

const base = { totp_enabled: false, mfa_prompt_dismissed: false, must_change_password: false };

describe('shouldOfferMfa', () => {
  it('offers once to an account without 2FA', () => {
    expect(shouldOfferMfa(base, false)).toBe(true);
    expect(shouldOfferMfa(base, true)).toBe(false);
  });

  it('does not offer when 2FA is on, the prompt was declined or a password change is forced', () => {
    expect(shouldOfferMfa({ ...base, totp_enabled: true }, false)).toBe(false);
    expect(shouldOfferMfa({ ...base, mfa_prompt_dismissed: true }, false)).toBe(false);
    expect(shouldOfferMfa({ ...base, must_change_password: true }, false)).toBe(false);
  });

  it('does not offer while the session is unknown', () => {
    expect(shouldOfferMfa(undefined, false)).toBe(false);
    expect(shouldOfferMfa(null, false)).toBe(false);
  });
});
