/**
 * The words of a filter or chart load that did not land.
 *
 * The classic console ran every filter load of the Alerts, Syslog, Traps,
 * Events and Audit tables (and of their charts) through one routine: the
 * previous results stay on screen under an overlay with Cancel, and a load
 * that is cancelled or fails says so — "showing the previous results" when
 * there are any — with Retry. The hooks in `use-filter-load.ts` and
 * `use-chart-load.ts` carry that behaviour; this module holds the pure rules.
 */

export type FilterLoadOutcome = 'cancelled' | 'failed' | 'refresh-failed';

export interface FilterLoadNotice {
  message: string;
  onRetry?: () => void;
  onDismiss?: () => void;
}

/** The notice text for a load that did not land. */
export function filterLoadMessage(
  outcome: FilterLoadOutcome,
  hadResults: boolean,
  what = 'results',
): string {
  const tail = hadResults ? ' — showing the previous results' : '';
  switch (outcome) {
    case 'cancelled':
      return `Cancelled${tail}.`;
    case 'failed':
      return `Could not load the ${what}${tail}.`;
    case 'refresh-failed':
      return `Could not refresh the ${what}${tail}.`;
  }
}

/**
 * Whether a load that did not land should put the controls back to the query
 * whose results are on screen.
 *
 * Only when there IS such a query and it differs from the one that failed:
 * restoring onto itself would loop, and with nothing shown there is nothing
 * to go back to (the page's own error state, with Retry, says what failed).
 */
export function shouldRestoreShown(shownHash: string | null, failedHash: string): boolean {
  return shownHash !== null && shownHash !== failedHash;
}
