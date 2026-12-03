import { describe, expect, it } from 'vitest';
import { filterLoadMessage, shouldRestoreShown } from './filter-load';

describe('filterLoadMessage', () => {
  it('says the previous results are still shown when there are any', () => {
    expect(filterLoadMessage('cancelled', true)).toBe('Cancelled — showing the previous results.');
    expect(filterLoadMessage('failed', true, 'alerts')).toBe(
      'Could not load the alerts — showing the previous results.',
    );
    expect(filterLoadMessage('refresh-failed', true, 'traps')).toBe(
      'Could not refresh the traps — showing the previous results.',
    );
  });

  it('does not promise previous results that are not there', () => {
    expect(filterLoadMessage('cancelled', false)).toBe('Cancelled.');
    expect(filterLoadMessage('failed', false, 'chart')).toBe('Could not load the chart.');
  });
});

describe('shouldRestoreShown', () => {
  it('restores only to a different query that is on screen', () => {
    expect(shouldRestoreShown('a', 'b')).toBe(true);
    // Restoring onto itself would loop.
    expect(shouldRestoreShown('a', 'a')).toBe(false);
    // Nothing on screen: the page's own error state says what failed.
    expect(shouldRestoreShown(null, 'b')).toBe(false);
  });
});
