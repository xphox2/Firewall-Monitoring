/**
 * The browser-error beacon.
 *
 * An uncaught error or an unhandled promise rejection in the console is
 * otherwise visible only in the operator's own devtools. The server has an
 * endpoint for exactly this (`POST /api/client-error`, a best-effort beacon
 * that writes one log line), so client failures in production reach the
 * server log.
 *
 * The reporter is capped per page load: a render loop that throws on every
 * frame must not flood the log. And it can never throw itself.
 */

/** The body `POST /api/client-error` binds (handlers_clienterror.go). */
export interface ClientErrorReport {
  message: string;
  source: string;
  line: number;
  col: number;
  stack: string;
  url: string;
}

export const CLIENT_ERROR_MAX_PER_LOAD = 5;
export const CLIENT_ERROR_ENDPOINT = '/api/client-error';

function clip(value: unknown, max: number): string {
  if (value === null || value === undefined) return '';
  let text: string;
  try {
    text = String(value);
  } catch {
    text = '';
  }
  return text.length > max ? text.slice(0, max) : text;
}

const URL_WITH_QUERY = /(\bhttps?:\/\/[^\s?#"'()<>]+|\/[A-Za-z0-9_\-.~%/]+)[?#][^\s"'()<>]*/g;
const NAMED_SECRET =
  /\b(pass(?:word|wd)?|token|secret|registration[_-]?key|api[_-]?key|totp|otp|authorization|cookie)\b(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&)}\]]+)/gi;

/**
 * Text that is safe to write to the server log.
 *
 * A message or a stack can quote a URL, and a URL's query string or
 * fragment can hold what the operator was looking at (a filter, an address)
 * or a credential (a reset or invitation token). The beacon is
 * unauthenticated and its fields land in a log file, so every URL is cut at
 * its path and anything written as `password=…`, `token: …` and the like is
 * blanked. The path and the line numbers - what a stack is read for - stay.
 */
export function scrubClientErrorText(value: string): string {
  return value.replace(URL_WITH_QUERY, '$1').replace(NAMED_SECRET, '$1$2[redacted]');
}

/** The page address without its query string and fragment. */
export function scrubPageUrl(href: string): string {
  const cut = href.search(/[?#]/);
  return cut === -1 ? href : href.slice(0, cut);
}

/** What a thrown value says about itself. */
export function describeRejection(reason: unknown): { message: string; stack: string } {
  if (reason && typeof reason === 'object') {
    const obj = reason as { message?: unknown; stack?: unknown };
    const message = typeof obj.message === 'string' && obj.message ? obj.message : clip(reason, 1000);
    return { message, stack: typeof obj.stack === 'string' ? obj.stack : '' };
  }
  return { message: clip(reason, 1000), stack: '' };
}

export interface ClientErrorReporter {
  /** Reports one error. Returns true when it was sent. */
  report: (input: {
    message: unknown;
    source?: unknown;
    line?: unknown;
    col?: unknown;
    stack?: unknown;
  }) => boolean;
  /** How many reports this page load has sent. */
  sent: () => number;
}

export function createClientErrorReporter(options: {
  send: (report: ClientErrorReport) => void;
  url: () => string;
  max?: number;
}): ClientErrorReporter {
  const max = options.max ?? CLIENT_ERROR_MAX_PER_LOAD;
  let sent = 0;
  // The same error thrown on every poll is one finding, not five.
  const seen = new Set<string>();
  return {
    sent: () => sent,
    report: (input) => {
      try {
        const message = clip(scrubClientErrorText(clip(input.message, 4000)), 1000).trim();
        if (!message || sent >= max) return false;
        const source = clip(scrubPageUrl(clip(input.source, 2000)), 500);
        const line = Number.isFinite(Number(input.line)) ? Math.trunc(Number(input.line)) : 0;
        const col = Number.isFinite(Number(input.col)) ? Math.trunc(Number(input.col)) : 0;
        const key = `${message}|${source}|${line}|${col}`;
        if (seen.has(key)) return false;
        seen.add(key);
        sent += 1;
        options.send({
          message,
          source,
          line,
          col,
          stack: clip(scrubClientErrorText(clip(input.stack, 16000)), 4000),
          url: clip(scrubPageUrl(clip(options.url(), 4000)), 500),
        });
        return true;
      } catch {
        return false;
      }
    },
  };
}

function sendBeacon(report: ClientErrorReport) {
  const payload = JSON.stringify(report);
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
      navigator.sendBeacon(
        CLIENT_ERROR_ENDPOINT,
        new Blob([payload], { type: 'application/json' }),
      );
      return;
    }
    void fetch(CLIENT_ERROR_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
      keepalive: true,
    }).catch(() => {});
  } catch {
    // never let the reporter throw
  }
}

let installed: ClientErrorReporter | null = null;

/**
 * Installs the window listeners once and returns the reporter, so the error
 * boundary's caller can report a render error through the same cap.
 */
export function installClientErrorReporter(): ClientErrorReporter {
  if (installed) return installed;
  const reporter = createClientErrorReporter({
    send: sendBeacon,
    url: () => (typeof window !== 'undefined' ? window.location.href : ''),
  });
  installed = reporter;
  if (typeof window === 'undefined') return reporter;
  window.addEventListener('error', (event) => {
    reporter.report({
      message: event.message,
      source: event.filename,
      line: event.lineno,
      col: event.colno,
      stack: (event.error as { stack?: unknown } | null | undefined)?.stack,
    });
  });
  window.addEventListener('unhandledrejection', (event) => {
    const described = describeRejection(event.reason);
    reporter.report({ message: described.message, stack: described.stack });
  });
  return reporter;
}
