/**
 * The device's credentials.
 *
 * A credential is stored encrypted and read back MASKED, so the console
 * cannot tell "unchanged" from "empty" by looking at the value: a device
 * that holds one shows the mask, and a device that does not shows an empty
 * string.
 *
 * That distinction matters twice:
 *
 *  - the mask-or-empty rule on the server means an empty value means
 *    "leave unchanged", so a client that loads a device and saves it back
 *    cannot destroy the credential by resending the mask;
 *  - and the console has to know whether there is anything to CLEAR, which
 *    is the one operation the mask-or-empty rule makes impossible.
 */

/** The server's redaction mask for a stored secret. */
export const SECRET_MASK = '********';

/**
 * Whether the device HOLDS a credential for the field.
 *
 * The server masks every credential it holds and leaves an empty string for
 * a field it does not, so a non-empty value means there is one.
 *
 * The obvious mistake here is to treat the mask as "empty" — which is
 * exactly what a value comparison would do — and then the control that
 * clears a credential never appears for the case it exists for: a
 * credential the device ALREADY holds.
 */
export function hasStoredCredential(stored: unknown): boolean {
  return typeof stored === 'string' && stored !== '';
}

/**
 * Whether the value is the mask — so the stored credential is there but
 * its value is not known.
 */
export function isMaskedSecret(stored: unknown, revealed: boolean): boolean {
  return !revealed && stored === SECRET_MASK;
}

/** The two halves of an OPNsense API credential. */
export interface OpnsenseCredential {
  key: string;
  secret: string;
}

/**
 * Splits a stored OPNsense credential into its key and secret.
 *
 * OPNsense authenticates with HTTP basic auth (an API key and its secret).
 * The device holds them in its ONE `api_token` field as "key:secret", and
 * the collector splits on the FIRST colon, so a secret may contain a colon
 * and a key may not.
 */
export function splitOpnsenseCredential(token: string | null | undefined): OpnsenseCredential {
  const value = token ?? '';
  const sep = value.indexOf(':');
  return sep >= 0 ? { key: value.slice(0, sep), secret: value.slice(sep + 1) } : { key: value, secret: '' };
}

/**
 * The `api_token` value two OPNsense inputs stand for, and what stops the
 * save. Both empty means "keep the stored credential" (an empty value leaves
 * it alone on the server). Only one of the two would store a broken "key:"
 * or ":secret" credential, so it is refused, as V1 refused it. The mask is
 * never a value: it means the stored credential, which is not known here.
 */
export function opnsenseCredentialValue(input: OpnsenseCredential): { value: string; problem: string | null } {
  const key = input.key === SECRET_MASK ? '' : input.key.trim();
  const secret = input.secret === SECRET_MASK ? '' : input.secret.trim();
  if (!key && !secret) return { value: '', problem: null };
  if (!key || !secret) {
    return {
      value: `${key}:${secret}`,
      problem:
        'OPNsense API access needs BOTH the key and the secret (or leave both blank to keep the current credential).',
    };
  }
  if (key.includes(':')) {
    return { value: `${key}:${secret}`, problem: 'The OPNsense API key cannot contain a colon.' };
  }
  return { value: `${key}:${secret}`, problem: null };
}
