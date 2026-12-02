import { Plus, Trash2 } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  ESCALATION_CHANNELS,
  emptyEscalationStep,
  type EscalationStepDraft,
} from '@/lib/alert-policy-escalation';

interface Props {
  steps: EscalationStepDraft[];
  onChange: (steps: EscalationStepDraft[]) => void;
  disabled?: boolean;
}

const INPUT =
  'rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text focus:border-accent focus:outline-hidden disabled:opacity-50';

/**
 * The escalation chain of a notification profile.
 *
 * Each row is one tier: "after N minutes", the channels it pages, and an
 * optional email-recipient override. The server requires the chain to be
 * strictly ascending by minutes with at least one known channel per step, so
 * the rows are kept sorted and the chain is validated before the save.
 */
export function EscalationStepsEditor({ steps, onChange, disabled }: Props) {
  const update = (index: number, patch: Partial<EscalationStepDraft>) => {
    onChange(steps.map((step, i) => (i === index ? { ...step, ...patch } : step)));
  };

  const toggleChannel = (index: number, channel: string) => {
    const current = steps[index]?.channels ?? [];
    const next = current.includes(channel)
      ? current.filter((c) => c !== channel)
      : [...current, channel];
    update(index, { channels: next });
  };

  return (
    <div className="space-y-3">
      <p className="text-xs text-text-faint">
        Optional tiered chain — e.g. step 1: Slack after 5 min; step 2: PagerDuty + email after 15
        min. Each step fires once per unacknowledged alert, to exactly its channels. When steps are
        defined they replace the simple escalation above. The chain is stored in ascending order of
        minutes.
      </p>

      {steps.length === 0 && (
        <p className="rounded-md border border-border bg-bg-panel/40 p-3 text-xs text-text-faint">
          No escalation steps. The simple escalation (after N minutes, M repeats) applies.
        </p>
      )}

      <div className="space-y-2">
        {steps.map((step, index) => (
          <div
            key={index}
            className="rounded-lg border border-border bg-bg-panel/40 p-3"
          >
            <div className="flex flex-wrap items-end gap-3">
              <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
                <span>after</span>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={step.afterMinutes}
                  disabled={disabled}
                  aria-label={`Escalation step ${index + 1} minutes`}
                  onChange={(e) => update(index, { afterMinutes: e.target.value })}
                  className={cn(INPUT, 'w-20 font-mono')}
                />
                <span>min</span>
              </label>
              <button
                type="button"
                disabled={disabled}
                onClick={() => onChange(steps.filter((_, i) => i !== index))}
                aria-label={`Remove escalation step ${index + 1}`}
                className="ml-auto rounded border border-sig-crit/30 bg-sig-crit/10 p-1 text-sig-crit-text disabled:opacity-40"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1">
              {ESCALATION_CHANNELS.map((channel) => (
                <label
                  key={channel}
                  className="inline-flex items-center gap-1.5 text-[11px] text-text-dim"
                >
                  <input
                    type="checkbox"
                    checked={step.channels.includes(channel)}
                    disabled={disabled}
                    onChange={() => toggleChannel(index, channel)}
                  />
                  <span>{channel}</span>
                </label>
              ))}
            </div>

            <label className="mt-2 block">
              <span className="mb-1 block text-[11px] text-text-dim">
                Email recipients override (optional)
              </span>
              <input
                type="text"
                value={step.recipients}
                disabled={disabled}
                aria-label={`Escalation step ${index + 1} recipients`}
                placeholder="ops@example.com, oncall@example.com"
                onChange={(e) => update(index, { recipients: e.target.value })}
                className={cn(INPUT, 'w-full font-mono')}
              />
            </label>
          </div>
        ))}
      </div>

      <button
        type="button"
        disabled={disabled}
        onClick={() => onChange([...steps, emptyEscalationStep()])}
        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover disabled:opacity-50"
      >
        <Plus className="h-3.5 w-3.5" />
        Add step
      </button>
    </div>
  );
}
