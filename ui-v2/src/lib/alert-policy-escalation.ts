/**
 * The escalation chain of a notification profile.
 *
 * `escalation_steps` is a JSON array stored on the policy row:
 *   [{"after_minutes":5,"channels":["slack"],"recipients":"a@b"}, …]
 *
 * The server validates it on every write (alerts.ParseEscalationSteps):
 * at most 10 steps, `after_minutes` >= 1, STRICTLY ascending, at least one
 * known channel per step, and the channel names are exactly the seven below.
 * When the chain is non-empty it REPLACES the thin "escalate after N minutes,
 * repeat M times" model; when it is empty the legacy model applies.
 */

export const ESCALATION_CHANNELS = [
  'email',
  'slack',
  'discord',
  'webhook',
  'pagerduty',
  'opsgenie',
  'teams',
] as const;

export type EscalationChannel = (typeof ESCALATION_CHANNELS)[number];

export interface EscalationStepDraft {
  afterMinutes: string;
  channels: string[];
  recipients: string;
}

export const MAX_ESCALATION_STEPS = 10;

export function emptyEscalationStep(afterMinutes = 5): EscalationStepDraft {
  return { afterMinutes: String(afterMinutes), channels: [], recipients: '' };
}

/** Reads the stored chain. A malformed value reads as "no steps". */
export function parseEscalationSteps(raw?: string | null): EscalationStepDraft[] {
  if (!raw || !raw.trim()) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  return parsed
    .filter((step): step is Record<string, unknown> => !!step && typeof step === 'object')
    .map((step) => ({
      afterMinutes: String(step.after_minutes ?? 5),
      channels: Array.isArray(step.channels)
        ? step.channels.map((channel) => String(channel)).filter(Boolean)
        : [],
      recipients: typeof step.recipients === 'string' ? step.recipients : '',
    }));
}

/**
 * Serializes the rows into the stored JSON.
 *
 * Sorted by `after_minutes` (the server requires ascending order) and only
 * complete rows are emitted: a step without minutes or without a channel
 * would be refused by the server, so it is dropped here — the editor flags it
 * separately so the operator sees why it did not survive.
 */
export function buildEscalationSteps(steps: EscalationStepDraft[]): string {
  const complete = (steps ?? [])
    .map((step) => ({
      after_minutes: Number(step.afterMinutes),
      channels: (step.channels ?? []).filter((channel) =>
        (ESCALATION_CHANNELS as readonly string[]).includes(channel),
      ),
      recipients: (step.recipients ?? '').trim(),
    }))
    .filter((step) => Number.isFinite(step.after_minutes) && step.after_minutes > 0)
    .filter((step) => step.channels.length > 0)
    .sort((a, b) => a.after_minutes - b.after_minutes)
    .map((step) =>
      step.recipients
        ? {
            after_minutes: step.after_minutes,
            channels: step.channels,
            recipients: step.recipients,
          }
        : { after_minutes: step.after_minutes, channels: step.channels },
    );
  return complete.length ? JSON.stringify(complete) : '';
}

/**
 * The problem with the chain, or null when the server would accept it.
 *
 * The rules mirror alerts.ParseEscalationSteps so the operator sees the
 * refusal before the save instead of after it.
 */
export function escalationStepsError(steps: EscalationStepDraft[]): string | null {
  const rows = steps ?? [];
  if (rows.length > MAX_ESCALATION_STEPS) {
    return `Escalation chains hold at most ${MAX_ESCALATION_STEPS} steps`;
  }
  const minutes: number[] = [];
  for (const [index, step] of rows.entries()) {
    const value = Number(step.afterMinutes);
    // The server decodes after_minutes into an int: 5.5 is refused as
    // invalid JSON, so a fraction is caught here with a readable message.
    if (!Number.isInteger(value) || value < 1) {
      return `Step ${index + 1}: "after N minutes" must be a whole number, 1 or more`;
    }
    minutes.push(value);
    const raw = step.channels ?? [];
    const channels = raw.filter((channel) =>
      (ESCALATION_CHANNELS as readonly string[]).includes(channel),
    );
    if (channels.length !== raw.length) {
      return `Step ${index + 1}: unknown channel`;
    }
    if (channels.length === 0) {
      return `Step ${index + 1}: pick at least one channel`;
    }
  }
  const sorted = [...minutes].sort((a, b) => a - b);
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i] === sorted[i - 1]) {
      return 'Escalation steps must use different "after N minutes" values';
    }
  }
  return null;
}

/** The steps sorted by minutes — the order the server stores them in. */
export function sortEscalationSteps(
  steps: EscalationStepDraft[],
): EscalationStepDraft[] {
  return [...(steps ?? [])].sort(
    (a, b) => (Number(a.afterMinutes) || 0) - (Number(b.afterMinutes) || 0),
  );
}
