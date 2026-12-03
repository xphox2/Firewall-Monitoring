/**
 * "Test connection" for a collector's listen address —
 * POST /admin/api/probes/test.
 *
 * The SERVER dials the address (a plain TCP connect, 5 s). It refuses
 * private, loopback, link-local and CGNAT addresses with a 400 — it must
 * not be usable to scan its own network — so a collector on a LAN address
 * cannot be tested from here, and the console says exactly that instead of
 * a generic failure.
 */
import { ApiError } from './api';

/** The collector's default listen port (the server assumes it for 0). */
export const DEFAULT_PROBE_PORT = 8089;

export interface ProbeTestDraft {
  address: string;
  port: string;
}

export function probeTestDraft(probe: { listen_address?: string; listen_port?: number } | null): ProbeTestDraft {
  return {
    address: probe?.listen_address?.trim() ?? '',
    port: probe?.listen_port ? String(probe.listen_port) : String(DEFAULT_PROBE_PORT),
  };
}

/** Why the draft cannot be tested yet, or null when it can. */
export function probeTestProblem(draft: ProbeTestDraft): string | null {
  if (!draft.address.trim()) return 'Enter the address the collector listens on.';
  const port = Number(draft.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'The port must be a number from 1 to 65535.';
  return null;
}

export function probeTestBody(draft: ProbeTestDraft): { listen_address: string; listen_port: number } {
  return { listen_address: draft.address.trim(), listen_port: Number(draft.port) };
}

/**
 * What a test answer is about: the collector and the exact address and port
 * sent. An answer is shown only while the drawer still holds the same key —
 * one that arrives after the operator switched collector or edited the
 * address describes something no longer on screen.
 */
export function probeTestKey(probeId: number | null | undefined, draft: ProbeTestDraft): string {
  const body = probeTestBody(draft);
  return `${probeId ?? 'new'}|${body.listen_address}|${body.listen_port}`;
}

export interface ProbeTestOutcome {
  tone: 'ok' | 'crit' | 'warn';
  title: string;
  detail: string;
}

/** The server's answer to a test that ran (200): reached or not. */
export function probeTestResult(raw: unknown): ProbeTestOutcome {
  const body = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const message = typeof body.message === 'string' ? body.message : '';
  if (body.online === true || body.success === true) {
    return { tone: 'ok', title: 'Reachable', detail: message || 'The server opened a TCP connection to the collector.' };
  }
  return {
    tone: 'crit',
    title: 'Not reachable',
    detail: `${message || 'The server could not connect'} — no TCP connection within 5 seconds. Check that the collector is running and that the address and port are open to the server.`,
  };
}

/**
 * A test the server refused. Its 400 message is shown as it is — "Invalid or
 * disallowed listen address" is the refusal of a private or unresolvable
 * address — with what it means.
 */
export function probeTestFailure(err: unknown): ProbeTestOutcome {
  if (err instanceof ApiError && err.status === 400) {
    const refusedAddress = /disallowed|invalid or/i.test(err.message);
    return {
      tone: 'warn',
      title: err.message,
      detail: refusedAddress
        ? 'The server only tests public addresses: a private, loopback, link-local or CGNAT address, or a name that does not resolve, is refused so the test cannot probe the server’s own network. A collector on a private address cannot be tested from here.'
        : 'The server refused the request.',
    };
  }
  const message = err instanceof Error ? err.message : 'The request failed.';
  return { tone: 'crit', title: 'The test could not run', detail: message };
}
