/**
 * The IRC bot pages: pure helpers.
 *
 * Wire shapes (internal/api/handlers/handlers_irc.go):
 *
 *   - POST /admin/api/irc/servers/test binds `server_host`, `server_port`,
 *     `use_tls`, `nick`, `username`, `password`, `sasl_enabled`,
 *     `sasl_username`, `sasl_password` — the server password travels as
 *     `password` here, NOT as the model's `server_password` — and answers
 *     `{ success, message }` with HTTP 200 either way;
 *   - GET responses carry every stored secret as the redaction mask.
 */

/** What the server returns in place of a stored secret. */
export const IRC_SECRET_MASK = '********';

export interface IrcServerDraft {
  server_host?: string;
  server_port?: number;
  use_tls?: boolean;
  nick?: string;
  username?: string;
  server_password?: string;
  sasl_enabled?: boolean;
  sasl_username?: string;
  sasl_password?: string;
}

export interface IrcTestBody {
  server_host: string;
  server_port: number;
  use_tls: boolean;
  nick: string;
  username: string;
  password: string;
  sasl_enabled: boolean;
  sasl_username: string;
  sasl_password: string;
}

/** A typed secret, or '' when the field still holds the redaction mask. */
function typedSecret(value: string | undefined): string {
  const v = value ?? '';
  return v === IRC_SECRET_MASK ? '' : v;
}

/** The body of a connection test, from the server form's draft. */
export function ircTestBody(draft: IrcServerDraft): IrcTestBody {
  return {
    server_host: (draft.server_host ?? '').trim(),
    server_port: Number(draft.server_port) || 0,
    use_tls: draft.use_tls !== false,
    nick: (draft.nick ?? '').trim(),
    username: (draft.username ?? '').trim(),
    password: typedSecret(draft.server_password),
    sasl_enabled: draft.sasl_enabled === true,
    sasl_username: (draft.sasl_username ?? '').trim(),
    sasl_password: typedSecret(draft.sasl_password),
  };
}

/**
 * Why a test cannot be sent yet, or null.
 *
 * The handler requires the host and the nick, and refuses a port outside
 * 1–65535 (0 means "default", 6667).
 */
export function ircTestBlocker(draft: IrcServerDraft): string | null {
  const body = ircTestBody(draft);
  if (!body.server_host) return 'Enter the server host first';
  if (!body.nick) return 'Enter the bot nick first';
  if (!Number.isInteger(body.server_port) || body.server_port < 0 || body.server_port > 65535) {
    return 'The port must be between 1 and 65535';
  }
  return null;
}

/**
 * True when the test would run WITHOUT a secret the saved server has.
 *
 * The form of a saved server shows the mask, not the secret, and the test
 * endpoint takes its credentials from the request alone: a masked field is
 * tested as "no password". The operator has to be told, or a failure reads
 * as "the credentials are wrong".
 */
export function ircTestOmitsStoredSecret(draft: IrcServerDraft): boolean {
  return (
    draft.server_password === IRC_SECRET_MASK ||
    (draft.sasl_enabled === true && draft.sasl_password === IRC_SECRET_MASK)
  );
}

export type IrcTone = 'ok' | 'warn' | 'crit' | 'mute';

/** The colour family of a server or channel status. */
export function ircStatusTone(status: string | undefined): IrcTone {
  switch (status) {
    case 'connected':
    case 'joined':
      return 'ok';
    case 'connecting':
    case 'pending':
      return 'warn';
    case 'error':
      return 'crit';
    default:
      return 'mute';
  }
}

/** The servers a message can be sent through: the connected ones. */
export function sendableServers<T extends { status?: string }>(servers: T[] | null | undefined): T[] {
  return (servers ?? []).filter((s) => s.status === 'connected');
}

/** The channels of one server the bot has joined. */
export function joinedChannels<T extends { server_id: number; status?: string }>(
  channels: T[] | null | undefined,
  serverId: number,
): T[] {
  return (channels ?? []).filter((c) => c.server_id === serverId && c.status === 'joined');
}

/** The status interval is stored in seconds and edited in minutes. */
export function statusIntervalMinutes(seconds: number | null | undefined): number {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s <= 0) return 5;
  return Math.max(1, Math.round(s / 60));
}

/** Minutes (1–1440) to the stored seconds. */
export function statusIntervalSeconds(minutes: number | string): number {
  const m = Math.round(Number(minutes));
  if (!Number.isFinite(m) || m < 1) return 60;
  return Math.min(1440, m) * 60;
}
