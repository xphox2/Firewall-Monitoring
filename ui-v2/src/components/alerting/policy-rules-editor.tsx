import { useMemo } from 'react';
import { cn } from '@/lib/utils';
import {
  hasStormSources,
  hasThresholdFields,
  type AlertRuleRow,
  type StoredAlertRule,
  type TriState,
} from '@/lib/alert-policy-rules';
import type { AlertTypeInfo } from '@/lib/event-profiles';

interface Props {
  /** The canonical alert-type registry (GET /admin/api/alert-types). */
  types: AlertTypeInfo[];
  /** The policy's stored rules — they decide which cells are live. */
  storedRules: StoredAlertRule[] | null | undefined;
  /** The editable rows (the parent owns them). */
  rows: AlertRuleRow[];
  onChange: (rows: AlertRuleRow[]) => void;
  disabled?: boolean;
}

const SEVERITIES: Array<[string, string]> = [
  ['', 'Inherit'],
  ['critical', 'Critical'],
  ['warning', 'Warning'],
  ['info', 'Info'],
];

const TRI_OPTIONS: Array<[TriState, string]> = [
  ['inherit', 'Inherit'],
  ['on', 'On'],
  ['off', 'Off'],
];

const INPUT =
  'w-full rounded border border-border bg-bg-panel px-1.5 py-1 font-mono text-[11px] text-text focus:border-accent focus:outline-hidden disabled:opacity-50';

/**
 * The per-alert-type rules table of a notification profile.
 *
 * One row per alert type from the server's registry, with the per-type
 * severity, threshold, recovery band, firing mode and the per-channel
 * tri-state overrides. "Inherit" leaves the channel on the profile's default;
 * "On"/"Off" override it for that type only.
 *
 * The table is the only editor of the policy's rules: they are saved with
 * `PUT /admin/api/alert-policies/:id/rules`, which REPLACES the policy's
 * whole rule set — so a type the registry does not list is carried through
 * unchanged by the payload builder.
 */
export function PolicyRulesEditor({
  types,
  storedRules,
  rows,
  onChange,
  disabled,
}: Props) {
  const storedByType = useMemo(
    () => new Map((storedRules ?? []).map((rule) => [rule.alert_type, rule])),
    [storedRules],
  );

  const update = (alertType: string, patch: Partial<AlertRuleRow>) => {
    onChange(rows.map((row) => (row.alert_type === alertType ? { ...row, ...patch } : row)));
  };

  const families = useMemo(() => {
    const map = new Map<string, AlertTypeInfo[]>();
    for (const info of types ?? []) {
      const list = map.get(info.family) ?? [];
      list.push(info);
      map.set(info.family, list);
    }
    return Array.from(map.entries());
  }, [types]);

  if (!types || types.length === 0) {
    return (
      <p className="rounded-md border border-border bg-bg-panel/40 p-4 text-xs text-text-faint">
        The server returned no alert types, so there is nothing to set a rule for. The stored
        rules are left untouched.
      </p>
    );
  }

  return (
    <div className="space-y-3">
      <p className="text-xs text-text-faint">
        Per-alert-type overrides for this profile. &ldquo;Inherit&rdquo; uses the profile&rsquo;s
        channel defaults; &ldquo;On&rdquo;/&ldquo;Off&rdquo; override one type only. The threshold
        cells apply to the metric types — the others are states and counts, so a threshold would
        be a dead knob. A type marked &ldquo;stored&rdquo; has a rule saved in this profile;
        &ldquo;Remove&rdquo; deletes that rule on the next save, so the type goes back to the
        profile&rsquo;s defaults.
      </p>

      <div className="overflow-x-auto rounded-md border border-border">
        <table className="w-full min-w-[1000px] border-collapse text-left">
          <thead className="bg-bg-panel/60">
            <tr>
              {[
                'Alert Type',
                'Severity',
                'Threshold',
                'Clear below',
                'Mode',
                'K',
                'Email',
                'Slack',
                'Discord',
                'Webhook',
                'Cooldown',
                'Stored rule',
              ].map((label) => (
                <th
                  key={label}
                  scope="col"
                  className="whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-wider text-text-faint"
                >
                  {label}
                </th>
              ))}
            </tr>
          </thead>
          {families.map(([family, familyTypes]) => (
            <tbody key={family}>
              <tr>
                <th
                  scope="colgroup"
                  colSpan={12}
                  className="bg-bg-panel/30 px-2 py-1 text-left text-[10px] font-semibold uppercase tracking-wider text-text-faint"
                >
                  {family}
                </th>
              </tr>
              {familyTypes.map((info) => {
                const row = rows.find((r) => r.alert_type === info.type);
                if (!row) return null;
                const stored = storedByType.get(info.type);
                const thresholdApplies = hasThresholdFields(info.type, stored);
                const stormApplies = hasStormSources(info.type);
                if (row.removed) {
                  return (
                    <tr key={info.type} className="border-t border-border/60 bg-sig-warn/5">
                      <th
                        scope="row"
                        className="whitespace-nowrap px-2 py-1.5 text-left font-mono text-[11px] font-normal text-text-faint line-through"
                        title={info.description}
                      >
                        {info.type}
                      </th>
                      <td colSpan={10} className="px-2 py-1.5 text-[11px] text-sig-warn-text">
                        The stored rule is removed when the profile is saved.
                      </td>
                      <td className="px-2 py-1.5">
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => update(info.type, { removed: false })}
                          aria-label={`Keep the stored rule for ${info.type}`}
                          className="rounded border border-border bg-bg-panel px-2 py-0.5 text-[10px] font-semibold uppercase text-text-dim hover:text-text disabled:opacity-50"
                        >
                          Undo
                        </button>
                      </td>
                    </tr>
                  );
                }
                return (
                  <tr key={info.type} className="border-t border-border/60">
                    <th
                      scope="row"
                      className="whitespace-nowrap px-2 py-1.5 text-left font-mono text-[11px] font-normal text-text"
                      title={info.description}
                    >
                      {info.type}
                    </th>
                    <td className="px-2 py-1.5">
                      <select
                        value={row.severity}
                        disabled={disabled}
                        aria-label={`Severity for ${info.type}`}
                        onChange={(e) => update(info.type, { severity: e.target.value })}
                        className={INPUT}
                      >
                        {SEVERITIES.map(([value, label]) => (
                          <option key={value} value={value}>
                            {label}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-2 py-1.5">
                      {thresholdApplies ? (
                        <input
                          type="number"
                          step="0.1"
                          min={0}
                          value={row.threshold}
                          disabled={disabled}
                          aria-label={`Threshold for ${info.type}`}
                          onChange={(e) => update(info.type, { threshold: e.target.value })}
                          placeholder="—"
                          className={cn(INPUT, 'w-20')}
                        />
                      ) : (
                        <span className="px-1 text-[11px] text-text-faint">—</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      {thresholdApplies ? (
                        <input
                          type="number"
                          step="0.1"
                          min={0}
                          value={row.clearThreshold}
                          disabled={disabled}
                          aria-label={`Clear below threshold for ${info.type}`}
                          onChange={(e) => update(info.type, { clearThreshold: e.target.value })}
                          placeholder="—"
                          className={cn(INPUT, 'w-20')}
                        />
                      ) : (
                        <span className="px-1 text-[11px] text-text-faint">—</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      {thresholdApplies ? (
                        <select
                          value={row.mode}
                          disabled={disabled}
                          aria-label={`Firing mode for ${info.type}`}
                          onChange={(e) => update(info.type, { mode: e.target.value })}
                          className={cn(INPUT, 'w-24')}
                        >
                          <option value="static">static</option>
                          <option value="zscore">zscore</option>
                        </select>
                      ) : (
                        <span className="px-1 text-[11px] text-text-faint">—</span>
                      )}
                    </td>
                    <td className="px-2 py-1.5">
                      {thresholdApplies ? (
                        <input
                          type="number"
                          step="0.1"
                          min={0}
                          value={row.zscoreK}
                          disabled={disabled}
                          aria-label={`Z-score K for ${info.type}`}
                          onChange={(e) => update(info.type, { zscoreK: e.target.value })}
                          placeholder="3"
                          className={cn(INPUT, 'w-16')}
                        />
                      ) : (
                        <span className="px-1 text-[11px] text-text-faint">—</span>
                      )}
                    </td>
                    {(
                      [
                        ['notifyEmail', 'Email'],
                        ['notifySlack', 'Slack'],
                        ['notifyDiscord', 'Discord'],
                        ['notifyWebhook', 'Webhook'],
                      ] as const
                    ).map(([field, label]) => (
                      <td key={field} className="px-2 py-1.5">
                        <select
                          value={row[field]}
                          disabled={disabled}
                          aria-label={`${label} channel for ${info.type}`}
                          onChange={(e) =>
                            update(info.type, { [field]: e.target.value as TriState })
                          }
                          className={cn(INPUT, 'w-24')}
                        >
                          {TRI_OPTIONS.map(([value, optionLabel]) => (
                            <option key={value} value={value}>
                              {optionLabel}
                            </option>
                          ))}
                        </select>
                      </td>
                    ))}
                    <td className="px-2 py-1.5">
                      <div className="flex items-center gap-1">
                        <input
                          type="number"
                          min={0}
                          value={row.cooldown}
                          disabled={disabled}
                          aria-label={`Cooldown minutes for ${info.type}`}
                          onChange={(e) => update(info.type, { cooldown: e.target.value })}
                          placeholder="—"
                          className={cn(INPUT, 'w-16')}
                        />
                        {stormApplies && (
                          <input
                            type="number"
                            min={0}
                            value={row.stormSources}
                            disabled={disabled}
                            aria-label={`Storm sources threshold for ${info.type}`}
                            title="Storm digest threshold: distinct sources per site/detector before the alerts collapse into one digest (blank = inherit the global value, 0 = disable)"
                            onChange={(e) => update(info.type, { stormSources: e.target.value })}
                            placeholder="storm"
                            className={cn(INPUT, 'w-16')}
                          />
                        )}
                      </div>
                    </td>
                    <td className="px-2 py-1.5">
                      {stored ? (
                        <div className="flex items-center gap-1.5">
                          <span className="text-[10px] uppercase text-text-faint">stored</span>
                          <button
                            type="button"
                            disabled={disabled}
                            onClick={() => update(info.type, { removed: true })}
                            aria-label={`Remove the stored rule for ${info.type}`}
                            className="rounded border border-sig-crit/30 bg-sig-crit/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text disabled:opacity-50"
                          >
                            Remove
                          </button>
                        </div>
                      ) : (
                        <span className="px-1 text-[11px] text-text-faint">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          ))}
        </table>
      </div>
    </div>
  );
}
