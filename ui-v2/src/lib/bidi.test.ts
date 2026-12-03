import { describe, expect, it } from 'vitest';
import { drawnLabel, stripBidiControls } from './bidi';

describe('stripBidiControls', () => {
  it('removes every embedding, override and isolate control', () => {
    const controls = ['‪', '‫', '‬', '‭', '‮', '⁦', '⁧', '⁨', '⁩'];
    for (const c of controls) {
      expect(stripBidiControls(`fw${c}-01`)).toBe('fw-01');
    }
  });

  it('removes the LRM, RLM and ALM marks', () => {
    expect(stripBidiControls('a‎b‏c؜d')).toBe('abcd');
  });

  it('defeats a right-to-left override spoof', () => {
    // Reads as "fw-branch" drawn, but is "fw-" + RLO + "hcnarb".
    expect(stripBidiControls('fw-‮hcnarb')).toBe('fw-hcnarb');
  });

  it('keeps ordinary text, including right-to-left letters', () => {
    expect(stripBidiControls('edge-01 (שלום)')).toBe('edge-01 (שלום)');
  });

  it('treats null and undefined as empty', () => {
    expect(stripBidiControls(null)).toBe('');
    expect(stripBidiControls(undefined)).toBe('');
  });
});

describe('drawnLabel', () => {
  it('strips before cutting, so a control never costs a character', () => {
    expect(drawnLabel('‮‮‮abcdef', 6)).toBe('abcdef');
  });

  it('cuts a long name with an ellipsis', () => {
    expect(drawnLabel('firewall-branch-office', 10)).toBe('firewall-…');
  });

  it('leaves a short name alone', () => {
    expect(drawnLabel('fw-01', 16)).toBe('fw-01');
    expect(drawnLabel('fw-01')).toBe('fw-01');
  });
});
