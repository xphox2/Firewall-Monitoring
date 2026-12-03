import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { clearMfaOffered } from '@/lib/mfa-offer';
import { LOGIN_PATH, safeNext } from '@/lib/login-next';
import { fetchPasskeyLoginConfig, passkeyLoginUsable } from '@/lib/passkey-config';
import {
  loginErrorMessage,
  passkeyNoticesOf,
  postPasswordLogin,
  postTotpCode,
  type LoginResult,
  type PasskeyNotice,
} from './login-api';
import { browserPasskeyLoginDeps, createPasskeyLogin, type PasskeyLogin } from './passkey-login';

/**
 * The sign-in page (`/admin/login`).
 *
 * It is its own small app, loaded instead of the console: no router, no
 * query cache, no `/admin/api/me` (there is no session to ask about). The
 * look comes from the console's stylesheet and tokens, and Day/Night follows
 * the `fwmon-theme` choice the shell applies before anything renders.
 *
 * The element ids `#username`, `#password`, `#login-btn` and `#error` are
 * what the local walk-through scripts (ui-v2/e2e-local/guard.mjs) drive, so
 * they stay.
 */

/** Where "Review passkeys" goes: the console's own profile. */
export const PROFILE_PASSKEYS_PATH = '/admin/v2/configuration/system?tab=profile';

type Step = 'password' | 'totp' | 'notices';

const FIELD_LABEL = 'mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-text-dim';
const FIELD_INPUT =
  'w-full rounded-md border border-border bg-bg-panel px-3 py-2.5 text-sm text-text ' +
  'focus:border-accent focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid ' +
  'focus-visible:outline-offset-2 focus-visible:outline-accent disabled:opacity-60';
const PRIMARY_BUTTON =
  'inline-flex w-full items-center justify-center rounded-md bg-accent px-4 py-2.5 text-sm font-semibold ' +
  'text-on-accent transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60 ' +
  'focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-2 ' +
  'focus-visible:outline-accent';
const SECONDARY_BUTTON =
  'inline-flex w-full items-center justify-center rounded-md border border-border bg-bg-panel px-4 py-2.5 ' +
  'text-sm font-medium text-text transition-colors hover:bg-bg-hover disabled:cursor-not-allowed ' +
  'disabled:opacity-60 focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid ' +
  'focus-visible:outline-offset-2 focus-visible:outline-accent';
const TEXT_LINK =
  'text-xs font-medium text-accent-text hover:underline focus:outline-hidden focus-visible:outline-2 ' +
  'focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-accent rounded-sm';

function readNext(): string | null {
  try {
    return new URLSearchParams(window.location.search).get('next');
  } catch {
    return null;
  }
}

/** `/admin/login`, keeping where the sign-in should land. */
function startOverHref(next: string | null): string {
  if (!next) return LOGIN_PATH;
  return `${LOGIN_PATH}?${new URLSearchParams({ next: safeNext(next) }).toString()}`;
}

/** The time a passkey was added, in the browser's own zone (the console's zone is not known yet). */
function addedAt(iso: string | undefined): string {
  if (!iso) return '';
  const when = new Date(iso);
  return Number.isNaN(when.getTime()) ? '' : ` — added ${when.toLocaleString()}`;
}

export function LoginApp() {
  const [next] = useState(readNext);
  const [step, setStep] = useState<Step>('password');
  const [error, setError] = useState('');
  const [notices, setNotices] = useState<PasskeyNotice[]>([]);

  useEffect(() => {
    document.title = 'Sign in - Firewall Monitor';
  }, []);

  /*
   * The one success path for password, code and passkey sign-in.
   *
   * It always lands on the console (or the console page in `next`): an
   * account that must change its password is then stopped by the server's
   * gate and the console's forced-change dialog, as for any sign-in. When
   * the server reports passkeys added since the last acknowledgement, those
   * are shown first and the operator chooses to review or continue.
   */
  const complete = (result: LoginResult) => {
    clearMfaOffered();
    const list = passkeyNoticesOf(result);
    if (list.length === 0) {
      window.location.assign(safeNext(next));
      return;
    }
    setError('');
    setNotices(list);
    setStep('notices');
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-bg px-4 py-10 font-sans text-text">
      <div className="w-full max-w-[400px]">
        <div className="rounded-xl border border-border bg-bg-card p-7 shadow-lg sm:p-8">
          <Brand />
          {step === 'notices' ? (
            <PasskeyNotices notices={notices} continueHref={safeNext(next)} />
          ) : (
            <>
              <div
                id="error"
                role="alert"
                className={
                  error
                    ? 'mb-5 rounded-md border border-sig-crit/30 bg-sig-crit/10 px-3 py-2 text-center text-xs font-medium text-sig-crit-text'
                    : undefined
                }
              >
                {error}
              </div>
              {step === 'password' ? (
                <PasswordForm
                  onTotp={() => setStep('totp')}
                  onSuccess={complete}
                  setError={setError}
                />
              ) : (
                <TotpForm next={next} onSuccess={complete} setError={setError} />
              )}
              <PasskeySignIn onSuccess={complete} setError={setError} />
            </>
          )}
        </div>
        {step !== 'notices' && (
          <div className="mt-5 text-center">
            <a href="/" className={TEXT_LINK}>
              &larr; Back to Dashboard
            </a>
          </div>
        )}
      </div>
    </main>
  );
}

function Brand() {
  return (
    <div className="mb-7 flex flex-col items-center text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-accent/30 bg-accent/15 text-accent-text">
        {/* A shield, drawn here rather than taken from the icon set. This
            page loads the entry (v2.js), the React chunk (vendor), its own
            LoginApp chunk and the small chunk it shares with the console
            (api, passkey-config, webauthn, mfa-offer). The icons chunk, the
            query library and the console's App and topology chunks are not
            loaded; e2e/login.spec.ts pins that list. */}
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          className="h-5 w-5"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z" />
        </svg>
      </div>
      <h1 className="font-display text-lg font-bold tracking-tight text-text">FIREWALL-MON</h1>
      <p className="mt-1 text-xs text-text-dim">Sign in to the operations console</p>
    </div>
  );
}

function Field({ label, htmlFor, children, hint }: { label: string; htmlFor: string; children: ReactNode; hint?: string }) {
  return (
    <div className="mb-5">
      <label htmlFor={htmlFor} className={FIELD_LABEL}>
        {label}
      </label>
      {children}
      {hint && <p className="mt-1.5 text-[11px] text-text-mute">{hint}</p>}
    </div>
  );
}

function PasswordForm({
  onTotp,
  onSuccess,
  setError,
}: {
  onTotp: () => void;
  onSuccess: (result: LoginResult) => void;
  setError: (message: string) => void;
}) {
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    try {
      const result = await postPasswordLogin(String(form.get('username') ?? ''), String(form.get('password') ?? ''));
      if (result.totp_required) {
        // The password is done; the server holds a 5-minute pending_2fa
        // cookie for the code step.
        setBusy(false);
        onTotp();
        return;
      }
      // Busy stays on while the page navigates away.
      onSuccess(result);
    } catch (err) {
      setError(loginErrorMessage(err, 'Invalid credentials'));
      setBusy(false);
    }
  };

  return (
    <form id="login-form" method="post" onSubmit={submit}>
      <Field label="Username" htmlFor="username">
        <input
          id="username"
          name="username"
          type="text"
          required
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          autoFocus
          className={FIELD_INPUT}
        />
      </Field>
      <Field label="Password" htmlFor="password">
        <input
          id="password"
          name="password"
          type="password"
          required
          autoComplete="current-password"
          className={FIELD_INPUT}
        />
      </Field>
      <button type="submit" id="login-btn" disabled={busy} className={PRIMARY_BUTTON}>
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
}

function TotpForm({
  next,
  onSuccess,
  setError,
}: {
  next: string | null;
  onSuccess: (result: LoginResult) => void;
  setError: (message: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      onSuccess(await postTotpCode(code.trim()));
    } catch (err) {
      setError(loginErrorMessage(err, 'Invalid code'));
      setCode('');
      setBusy(false);
      inputRef.current?.focus();
    }
  };

  return (
    <form id="totp-form" method="post" onSubmit={submit}>
      <Field
        label="Authentication code"
        htmlFor="totp-code"
        hint="Enter the code from your authenticator app, or a recovery code."
      >
        <input
          ref={inputRef}
          id="totp-code"
          name="totp-code"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder="6-digit code"
          required
          value={code}
          onChange={(e) => setCode(e.target.value)}
          className={`${FIELD_INPUT} text-center font-mono tracking-[0.3em]`}
        />
      </Field>
      <button type="submit" id="totp-btn" disabled={busy} className={PRIMARY_BUTTON}>
        {busy ? 'Verifying…' : 'Verify'}
      </button>
      <div className="mt-4 text-center">
        <a href={startOverHref(next)} className={TEXT_LINK}>
          Start over
        </a>
      </div>
    </form>
  );
}

/**
 * "Sign in with a passkey".
 *
 * Shown only after the server's passkey config passed the strict gate
 * (`passkeyLoginUsable`); with passkeys off, or a config that does not
 * answer within five seconds, there is no button and no error.
 */
function PasskeySignIn({
  onSuccess,
  setError,
}: {
  onSuccess: (result: LoginResult) => void;
  setError: (message: string) => void;
}) {
  const [usable, setUsable] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const controller = useRef<PasskeyLogin | null>(null);
  // A second click before React re-renders the disabled button must not
  // start a second ceremony.
  const attempting = useRef(false);

  useEffect(() => {
    let alive = true;
    void fetchPasskeyLoginConfig().then((config) => {
      if (!alive || !passkeyLoginUsable(config)) return;
      controller.current ??= createPasskeyLogin(browserPasskeyLoginDeps());
      setUsable(true);
      void controller.current.prefetch();
    });
    return () => {
      alive = false;
    };
  }, []);

  if (!usable) return null;

  const onClick = () => {
    const login = controller.current;
    if (!login || attempting.current) return;
    attempting.current = true;
    // FIRST, before any state update: with prefetched options this calls
    // navigator.credentials.get inside the click.
    const attempt = login.signIn();
    setWaiting(true);
    setError('');
    void attempt.then((outcome) => {
      if (outcome.kind === 'success') {
        onSuccess(outcome.result);
        return;
      }
      if (outcome.kind === 'failed') setError(outcome.message);
      attempting.current = false;
      setWaiting(false);
      // Fresh options for the next click.
      void login.prefetch();
    });
  };

  return (
    <div id="passkey-section" className="mt-6">
      <div className="mb-5 flex items-center gap-3 text-[11px] uppercase tracking-wider text-text-mute">
        <span className="h-px flex-1 bg-border" />
        <span>or</span>
        <span className="h-px flex-1 bg-border" />
      </div>
      <button type="button" id="passkey-btn" disabled={waiting} onClick={onClick} className={SECONDARY_BUTTON}>
        {waiting ? 'Waiting for passkey…' : 'Sign in with a passkey'}
      </button>
    </div>
  );
}

/**
 * Passkeys added since the account last acknowledged them.
 *
 * A passkey nobody on the account added is a takeover, so sign-in stops to
 * say so. The names are the account's own text, rendered as text.
 */
function PasskeyNotices({ notices, continueHref }: { notices: PasskeyNotice[]; continueHref: string }) {
  const continueRef = useRef<HTMLAnchorElement>(null);
  useEffect(() => {
    continueRef.current?.focus();
  }, []);
  return (
    <div id="passkey-notice" role="alert">
      <h2 className="mb-2 text-base font-semibold text-text">New passkey on your account</h2>
      <p className="mb-3 text-xs text-text-dim">These passkeys were added since you last checked:</p>
      <ul className="mb-3 list-disc space-y-1 pl-5 text-xs text-text">
        {notices.map((n, i) => (
          <li key={i}>
            &ldquo;{String(n?.name || 'Passkey')}&rdquo;{addedAt(n?.created_at)}
          </li>
        ))}
      </ul>
      <p className="mb-6 text-xs text-text-dim">
        If you did not add them, remove them on your Profile page and change your password. This notice keeps
        appearing at sign-in until you dismiss it on your Profile page.
      </p>
      <a href={PROFILE_PASSKEYS_PATH} className={`${PRIMARY_BUTTON} mb-3 no-underline`}>
        Review passkeys
      </a>
      <a ref={continueRef} href={continueHref} className={`${SECONDARY_BUTTON} no-underline`}>
        Continue
      </a>
    </div>
  );
}
