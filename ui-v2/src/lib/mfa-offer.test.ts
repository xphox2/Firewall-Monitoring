import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MFA_OFFERED_SESSION_KEY,
  clearMfaOffered,
  markMfaOffered,
  mfaAlreadyOffered,
  shouldOfferMfa,
} from './mfa-offer';

describe('clearMfaOffered', () => {
  afterEach(() => vi.unstubAllGlobals());

  function memoryStore() {
    const data = new Map<string, string>();
    return {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => void data.set(k, v),
      removeItem: (k: string) => void data.delete(k),
    };
  }

  it('makes the next sign-in offer 2FA again', () => {
    vi.stubGlobal('sessionStorage', memoryStore());
    markMfaOffered();
    expect(mfaAlreadyOffered()).toBe(true);
    clearMfaOffered();
    expect(mfaAlreadyOffered()).toBe(false);
    expect(sessionStorage.getItem(MFA_OFFERED_SESSION_KEY)).toBeNull();
  });

  it('does not throw when storage is blocked', () => {
    vi.stubGlobal('sessionStorage', {
      removeItem: () => {
        throw new Error('blocked');
      },
    });
    expect(() => clearMfaOffered()).not.toThrow();
  });
});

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
