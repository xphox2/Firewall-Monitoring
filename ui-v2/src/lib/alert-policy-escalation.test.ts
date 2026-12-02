import { describe, expect, it } from 'vitest';
import {
  buildEscalationSteps,
  emptyEscalationStep,
  escalationStepsError,
  parseEscalationSteps,
  sortEscalationSteps,
} from './alert-policy-escalation';

describe('parseEscalationSteps', () => {
  it('reads the stored chain', () => {
    const steps = parseEscalationSteps(
      '[{"after_minutes":5,"channels":["slack"],"recipients":"a@b"},{"after_minutes":15,"channels":["pagerduty","email"]}]',
    );
    expect(steps).toHaveLength(2);
    expect(steps[0]).toEqual({
      afterMinutes: '5',
      channels: ['slack'],
      recipients: 'a@b',
    });
    expect(steps[1].channels).toEqual(['pagerduty', 'email']);
  });

  it('reads a malformed or empty value as no steps', () => {
    expect(parseEscalationSteps('')).toEqual([]);
    expect(parseEscalationSteps(null)).toEqual([]);
    expect(parseEscalationSteps('{oops')).toEqual([]);
    expect(parseEscalationSteps('{"a":1}')).toEqual([]);
  });
});

describe('buildEscalationSteps', () => {
  it('serializes the rows the way the server parses them', () => {
    const json = buildEscalationSteps([
      { afterMinutes: '15', channels: ['pagerduty', 'email'], recipients: '' },
      { afterMinutes: '5', channels: ['slack'], recipients: 'ops@example.com' },
    ]);
    expect(JSON.parse(json)).toEqual([
      { after_minutes: 5, channels: ['slack'], recipients: 'ops@example.com' },
      { after_minutes: 15, channels: ['pagerduty', 'email'] },
    ]);
  });

  it('sorts by minutes', () => {
    const json = buildEscalationSteps([
      { afterMinutes: '30', channels: ['email'], recipients: '' },
      { afterMinutes: '5', channels: ['slack'], recipients: '' },
    ]);
    expect(JSON.parse(json).map((s: { after_minutes: number }) => s.after_minutes)).toEqual([
      5, 30,
    ]);
  });

  it('drops a step with no minutes or no channel', () => {
    const json = buildEscalationSteps([
      { afterMinutes: '5', channels: ['slack'], recipients: '' },
      { afterMinutes: '0', channels: ['email'], recipients: '' },
      { afterMinutes: '10', channels: [], recipients: '' },
    ]);
    expect(JSON.parse(json)).toHaveLength(1);
  });

  it('writes no chain at all when there is no complete step', () => {
    expect(buildEscalationSteps([])).toBe('');
    expect(buildEscalationSteps([emptyEscalationStep()])).toBe('');
  });
});

describe('escalationStepsError', () => {
  it('accepts a valid chain', () => {
    expect(
      escalationStepsError([
        { afterMinutes: '5', channels: ['slack'], recipients: '' },
        { afterMinutes: '15', channels: ['pagerduty'], recipients: '' },
      ]),
    ).toBeNull();
  });

  it('rejects a step without minutes or without a channel', () => {
    expect(escalationStepsError([{ afterMinutes: '0', channels: ['slack'], recipients: '' }])).toMatch(
      /after N minutes/,
    );
    expect(escalationStepsError([{ afterMinutes: '5', channels: [], recipients: '' }])).toMatch(
      /at least one channel/,
    );
  });

  it('rejects two steps at the same minute — the server wants them strictly ascending', () => {
    expect(
      escalationStepsError([
        { afterMinutes: '5', channels: ['slack'], recipients: '' },
        { afterMinutes: '5', channels: ['email'], recipients: '' },
      ]),
    ).toMatch(/different/);
  });

  it('rejects a fractional minute count — the server decodes an int', () => {
    expect(
      escalationStepsError([{ afterMinutes: '5.5', channels: ['slack'], recipients: '' }]),
    ).toMatch(/whole number/);
  });

  it('rejects an unknown channel', () => {
    expect(
      escalationStepsError([{ afterMinutes: '5', channels: ['carrier-pigeon'], recipients: '' }]),
    ).toMatch(/unknown channel/);
  });

  it('rejects more than ten steps', () => {
    const steps = Array.from({ length: 11 }, (_, i) => ({
      afterMinutes: String(i + 1),
      channels: ['slack'],
      recipients: '',
    }));
    expect(escalationStepsError(steps)).toMatch(/at most 10 steps/);
  });
});

describe('sortEscalationSteps', () => {
  it('orders the rows by minutes', () => {
    const sorted = sortEscalationSteps([
      { afterMinutes: '30', channels: ['email'], recipients: '' },
      { afterMinutes: '5', channels: ['slack'], recipients: '' },
    ]);
    expect(sorted.map((s) => s.afterMinutes)).toEqual(['5', '30']);
  });
});
