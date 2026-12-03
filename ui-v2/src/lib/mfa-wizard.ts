/**
 * The steps of the two-factor setup wizard.
 *
 * The classic console showed a row of progress dots over its wizard
 * (intro, password, scan, verify, codes, done — admin-profile.js). The V2
 * wizard scans and confirms on one screen and closes from the codes step,
 * so it has four: why 2FA, the password, scan & confirm, the recovery codes.
 */
export type MfaWizardStep = 'intro' | 'password' | 'scan' | 'codes';

export const MFA_WIZARD_STEPS: ReadonlyArray<{ id: MfaWizardStep; label: string }> = [
  { id: 'intro', label: 'Why 2FA' },
  { id: 'password', label: 'Password' },
  { id: 'scan', label: 'Scan & confirm' },
  { id: 'codes', label: 'Recovery codes' },
];

/** The step the wizard is on, from its state. */
export function mfaWizardStep(state: {
  introDone: boolean;
  staged: boolean;
  recoveryCodes: boolean;
}): MfaWizardStep {
  if (state.recoveryCodes) return 'codes';
  if (state.staged) return 'scan';
  return state.introDone ? 'password' : 'intro';
}

/** Where each step stands relative to the current one. */
export function mfaStepStates(
  current: MfaWizardStep,
): Array<{ id: MfaWizardStep; label: string; state: 'done' | 'current' | 'todo' }> {
  const at = MFA_WIZARD_STEPS.findIndex((step) => step.id === current);
  return MFA_WIZARD_STEPS.map((step, i) => ({
    ...step,
    state: i < at ? 'done' : i === at ? 'current' : 'todo',
  }));
}
