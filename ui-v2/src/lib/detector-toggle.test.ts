import { describe, expect, it } from 'vitest';
import { detectorToggleOptions, detectorToggleState, detectorToggleValue } from './detector-toggle';

describe('detector toggle (three-state)', () => {
  it('reads "1", "0" and anything else as on, off and default', () => {
    expect(detectorToggleState('1')).toBe('on');
    expect(detectorToggleState(' 0 ')).toBe('off');
    expect(detectorToggleState('')).toBe('default');
    expect(detectorToggleState(undefined)).toBe('default');
    expect(detectorToggleState(null)).toBe('default');
    // The poller ignores any other value, so it is the default too.
    expect(detectorToggleState('true')).toBe('default');
  });

  it('saves blank for the default, so the override is cleared', () => {
    expect(detectorToggleValue('default')).toBe('');
    expect(detectorToggleValue('on')).toBe('1');
    expect(detectorToggleValue('off')).toBe('0');
  });

  it('round-trips every choice', () => {
    for (const state of ['default', 'on', 'off'] as const) {
      expect(detectorToggleState(detectorToggleValue(state))).toBe(state);
    }
  });

  it('names what the default falls back to', () => {
    const options = detectorToggleOptions('1');
    expect(options.map((o) => o.value)).toEqual(['default', 'on', 'off']);
    expect(options[0]!.label).toBe('Default (on, or the DETECT_* environment value)');
    expect(detectorToggleOptions('0')[0]!.label).toContain('Default (off');
  });
});
