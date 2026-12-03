import { apiFetchWithDeadline } from './api';

/**
 * Whether passkeys are switched on (`GET /api/auth/passkey/config`).
 *
 * Plain functions only. The console's React Query hook lives in
 * `use-passkey-config.ts`: the sign-in page imports this module, and a hook
 * here would make it download the query library for nothing.
 *
 * The endpoint is public and always answers: `{enabled:false}` when the
 * server has no passkey configuration, else the relying-party id and the
 * origins a ceremony may run on. With passkeys off, every other passkey
 * route answers 404 - so the console asks here FIRST and hides the passkey
 * controls instead of offering a button that can only fail.
 */
export interface PasskeyConfig {
  enabled?: boolean;
  rp_id?: string;
  origins?: string[] | null;
}

export type PasskeyAvailability = 'unknown' | 'enabled' | 'disabled';

export function passkeyAvailability(
  config: PasskeyConfig | null | undefined,
  failed: boolean,
): PasskeyAvailability {
  if (config && typeof config === 'object' && typeof config.enabled === 'boolean') {
    return config.enabled ? 'enabled' : 'disabled';
  }
  // No answer (still loading, or the request failed): not known either way.
  return failed ? 'unknown' : 'unknown';
}

/**
 * True when this page's origin is one the server accepts for a ceremony.
 * An empty or missing list means the server did not say, which is not a
 * refusal.
 */
export function passkeyOriginAllowed(
  config: PasskeyConfig | null | undefined,
  origin: string,
): boolean {
  const origins = config?.origins ?? [];
  if (origins.length === 0) return true;
  const here = origin.replace(/\/+$/, '').toLowerCase();
  return origins.some((o) => String(o).replace(/\/+$/, '').toLowerCase() === here);
}

/** What the sign-in page needs from the browser to offer a passkey. */
export interface PasskeyLoginEnvironment {
  origin: string;
  isSecureContext: boolean;
  hasPublicKeyCredential: boolean;
  hasCredentialsGet: boolean;
}

export function browserPasskeyEnvironment(): PasskeyLoginEnvironment {
  const hasWindow = typeof window !== 'undefined';
  return {
    origin: hasWindow ? window.location.origin : '',
    isSecureContext: hasWindow && window.isSecureContext === true,
    hasPublicKeyCredential: hasWindow && typeof window.PublicKeyCredential !== 'undefined',
    hasCredentialsGet:
      typeof navigator !== 'undefined' && typeof navigator.credentials?.get === 'function',
  };
}

/**
 * Whether the sign-in page offers "Sign in with a passkey".
 *
 * STRICTER than `passkeyOriginAllowed` (the profile's lenient check), on
 * purpose. A signed-in operator managing passkeys gets the controls and a
 * clear error if the ceremony is refused; a signed-out visitor gets a button
 * that can only fail, with no way to tell why. So the button shows only when
 * the server listed origins AND this page's origin is exactly one of them
 * (an empty list hides it), the page is a secure context, and the browser
 * can run `credentials.get`. The password form is offered either way.
 */
export function passkeyLoginUsable(
  config: PasskeyConfig | null | undefined,
  env: PasskeyLoginEnvironment = browserPasskeyEnvironment(),
): boolean {
  if (!config || config.enabled !== true) return false;
  if (!Array.isArray(config.origins) || config.origins.length === 0) return false;
  if (!env.isSecureContext || !env.hasPublicKeyCredential || !env.hasCredentialsGet) return false;
  // An EXACT match, as the classic sign-in page did (`origins.indexOf`). The
  // profile's check folds case and trailing slashes; here a configured
  // origin that only matches after such folding is a configuration the
  // signed-out visitor cannot see or fix, so the button stays hidden rather
  // than risk a ceremony the server then refuses.
  return config.origins.includes(env.origin);
}

/** How long the sign-in page waits for the passkey config before giving up. */
export const PASSKEY_CONFIG_TIMEOUT_MS = 5_000;

/**
 * The passkey config for the sign-in page. Never rejects: a failure, a
 * timeout or an odd answer all mean "disabled", so a slow or broken config
 * endpoint only hides the passkey button and never blocks the password form.
 */
export async function fetchPasskeyLoginConfig(): Promise<PasskeyConfig> {
  try {
    const config = await apiFetchWithDeadline<PasskeyConfig>(
      '/api/auth/passkey/config',
      PASSKEY_CONFIG_TIMEOUT_MS,
      { skipAuthRedirect: true },
    );
    if (!config || config.enabled !== true) return { enabled: false, origins: [] };
    return {
      enabled: true,
      origins: Array.isArray(config.origins) ? config.origins : [],
      rp_id: config.rp_id ?? '',
    };
  } catch {
    return { enabled: false, origins: [] };
  }
}

/** What a failed `navigator.credentials.create` means for the operator. */
export function passkeyCreateError(err: unknown): { silent: boolean; message: string } {
  const name = err && typeof err === 'object' ? (err as { name?: unknown }).name : undefined;
  // The operator closed the browser prompt (or it timed out): not a failure.
  if (name === 'NotAllowedError' || name === 'AbortError') {
    return { silent: true, message: 'Passkey registration was cancelled.' };
  }
  if (name === 'InvalidStateError') {
    return {
      silent: false,
      message: 'This authenticator already holds a passkey for your account.',
    };
  }
  const message =
    err && typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string'
      ? ((err as { message: string }).message)
      : '';
  return { silent: false, message: message || 'Passkey registration failed' };
}

/** `Synced`, `Can sync (not backed up yet)` or `This device only`. */
export function passkeySyncLabel(passkey: {
  backup_eligible?: boolean;
  backup_state?: boolean;
}): string {
  if (passkey.backup_eligible && passkey.backup_state) return 'Synced';
  if (passkey.backup_eligible) return 'Can sync (not backed up yet)';
  return 'This device only';
}
