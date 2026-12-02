/**
 * What the syslog total counts.
 *
 * `GET /admin/api/syslog/stats` answers from one of two sources, and they
 * count different things: stored rows over exactly N hours, or - when
 * `window_from` is set - messages RECEIVED, from the ingest meter, in whole
 * UTC hours. With `partial`, the meter holds counts only from
 * `coverage_from` on. The tile says which, so "0" is not read against the
 * wrong definition.
 */
export interface SyslogStatsBasisInput {
  window_from?: string | null;
  partial?: boolean;
  coverage_from?: string | null;
}

/** "24h" → "1d"-style label for a window in hours. */
export function hoursRangeLabel(hours: number): string {
  return hours >= 24 && hours % 24 === 0 ? `${hours / 24}d` : `${hours}h`;
}

/**
 * The basis line under the total.
 *
 * `formatWhen` is the display-timezone formatter.
 */
export function syslogStatsBasis(
  stats: SyslogStatsBasisInput | null | undefined,
  hours: number,
  formatWhen: (iso: string) => string,
): string {
  if (!stats?.window_from) return `Stored, last ${hoursRangeLabel(hours)}`;
  const from = stats.partial && stats.coverage_from ? stats.coverage_from : stats.window_from;
  if (Number.isNaN(new Date(from).getTime())) return 'Received, whole hours';
  const when = formatWhen(from);
  return stats.partial
    ? `Received since ${when} (earliest counts held), whole hours`
    : `Received since ${when}, whole hours`;
}
