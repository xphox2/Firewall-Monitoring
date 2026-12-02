/**
 * The commands queued for a collector probe.
 *
 * The wire shape is `models.ProbeCommand` (internal/models/models.go), read
 * from GET /admin/api/probes/:id/commands. The payload is never serialized.
 * A command is cancelled with DELETE /admin/api/probes/:id/commands/:cmdid,
 * where `:cmdid` is the command's `command_id` (the UUID), not its row id.
 */

export interface ProbeCommand {
  id: number;
  /** The idempotency key shared with the collector — the id a cancel names. */
  command_id: string;
  probe_id: number;
  /** 0 = a probe-level command (a noop). */
  device_id?: number;
  type: string;
  /** pending · dispatched · succeeded · failed · expired */
  status: string;
  result?: string;
  attempts?: number;
  created_at?: string;
  updated_at?: string;
  expires_at?: string;
}

export type ProbeCommandTone = 'ok' | 'warn' | 'crit' | 'mute';

/**
 * Whether the server would still cancel this command.
 *
 * CancelProbeCommand only touches a pending or dispatched command; for any
 * other status it answers 404 "already terminal".
 */
export function isLiveCommand(command: Pick<ProbeCommand, 'status'>): boolean {
  return command.status === 'pending' || command.status === 'dispatched';
}

/** The colour family of a command's status. */
export function commandTone(status: string): ProbeCommandTone {
  switch (status) {
    case 'succeeded':
      return 'ok';
    case 'pending':
    case 'dispatched':
      return 'warn';
    case 'failed':
      return 'crit';
    default:
      return 'mute';
  }
}

/** The operator's name for a command type. */
export function commandTypeLabel(type: string): string {
  switch (type) {
    case 'noop':
      return 'Heartbeat test (noop)';
    case 'ipsec_preflight':
      return 'IPsec pre-flight';
    case 'apply_ipsec':
      return 'IPsec apply';
    case 'remove_ipsec':
      return 'IPsec remove';
    case 'ipsec_status':
      return 'IPsec status';
    case 'ipsec_telemetry':
      return 'IPsec telemetry';
    default:
      return type || 'unknown';
  }
}

/** The number of commands the server would still cancel. */
export function liveCommandCount(commands: ProbeCommand[] | null | undefined): number {
  return (commands ?? []).filter(isLiveCommand).length;
}
