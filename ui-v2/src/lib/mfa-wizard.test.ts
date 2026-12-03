import { describe, expect, it } from 'vitest';
import { mfaStepStates, mfaWizardStep } from './mfa-wizard';

describe('mfaWizardStep', () => {
  it('opens on the explanation until the operator chooses to set up', () => {
    expect(mfaWizardStep({ introDone: false, staged: false, recoveryCodes: false })).toBe('intro');
    expect(mfaWizardStep({ introDone: true, staged: false, recoveryCodes: false })).toBe('password');
  });

  it('follows the server: a staged secret is the scan step, codes are the last', () => {
    expect(mfaWizardStep({ introDone: true, staged: true, recoveryCodes: false })).toBe('scan');
    expect(mfaWizardStep({ introDone: true, staged: true, recoveryCodes: true })).toBe('codes');
  });
});

describe('mfaStepStates', () => {
  it('marks the steps before the current one done and the rest to do', () => {
    expect(mfaStepStates('scan').map((s) => s.state)).toEqual(['done', 'done', 'current', 'todo']);
    expect(mfaStepStates('intro').map((s) => s.state)).toEqual(['current', 'todo', 'todo', 'todo']);
  });
});
