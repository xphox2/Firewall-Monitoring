/**
 * The notification-profile wire shape and the body the console sends.
 *
 * `models.AlertPolicy` is the contract (internal/models/models.go): the
 * handler binds a FRESH struct and db.UpdateAlertPolicy is a full-column
 * Save, so every persisted column must be present in the body or it is
 * written back as its zero value. The read path masks the per-policy
 * webhook URLs as "********"; sending that mask back is what triggers the
 * handler's preserve-on-write restore (handlers_alert_policies.go:150-158).
 */

/** The placeholder the API substitutes for a stored webhook URL. */
export const REDACTED_MASK = '********';

/** One rule of a policy — `models.AlertRule` on the wire. */
export interface AlertPolicyRule {
  alert_type: string;
  enabled?: boolean;
  severity?: string;
  threshold?: number;
  clear_threshold?: number;
  mode?: string;
  zscore_k?: number;
  notify_email?: boolean | null;
  notify_slack?: boolean | null;
  notify_discord?: boolean | null;
  notify_webhook?: boolean | null;
  cooldown_minutes?: number | null;
  storm_sources?: number | null;
}

export interface AlertPolicy {
  id: number;
  name: string;
  description?: string;
  is_default?: boolean;
  // Wire fields match models.AlertPolicy exactly. The previous *_enabled names
  // were never bound by the handler, and because UpdateAlertPolicy binds a
  // fresh struct and Save()s every column, sending them silently disabled all
  // channels and erased the webhook URLs on the next edit.
  notify_email?: boolean;
  notify_slack?: boolean;
  notify_discord?: boolean;
  notify_teams?: boolean;
  notify_webhook?: boolean;
  notify_pagerduty?: boolean;
  notify_opsgenie?: boolean;
  email_recipients?: string;
  slack_webhook_url?: string;
  discord_webhook_url?: string;
  webhook_url?: string;
  cooldown_minutes?: number;
  escalation_enabled?: boolean;
  escalation_minutes?: number;
  escalation_repeat?: number;
  escalation_steps?: string;
  rules?: AlertPolicyRule[];
}

export interface AlertPolicyDraft {
  name: string;
  description: string;
  cooldown: string;
  email: boolean;
  slack: boolean;
  discord: boolean;
  teams: boolean;
  webhook: boolean;
  pagerduty: boolean;
  recipients: string;
  /** Opsgenie routing. */
  opsgenie?: boolean;
  /** Per-policy webhook URL overrides. */
  slackUrl?: string;
  discordUrl?: string;
  webhookUrl?: string;
  /** The default-policy flag. */
  isDefault?: boolean;
  /** The simple escalation model. */
  escalationEnabled?: boolean;
  escalationMinutes?: string;
  escalationRepeat?: string;
  /** The escalation chain, as the JSON the server parses. */
  escalationSteps?: string;
}

/** A positive integer, or the fallback. Mirrors V1's `parseInt(x) || n`. */
function positiveInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value <= 0) return fallback;
  return Math.trunc(value);
}

/** The cooldown of a new profile — the model's column default. */
export const DEFAULT_COOLDOWN_MINUTES = 5;

/**
 * Build the PUT/POST body for a notification profile.
 *
 * UpdateAlertPolicy binds a fresh models.AlertPolicy and calls db.Save (a
 * full-column write), so every persisted column must be present or it is
 * written back as its zero value. The read path masks webhook URLs as
 * "********"; sending that mask back is what triggers the handler's
 * preserve-on-write restore. `rules` is deliberately omitted: it is an
 * association edited through /alert-policies/:id/rules, and echoing a stale
 * array back into Save would upsert it.
 */
export function buildAlertPolicyBody(
  existing: Partial<AlertPolicy> | null,
  draft: AlertPolicyDraft,
): Record<string, unknown> {
  // A blank or non-numeric field takes the default; a typed number is kept as
  // it is (the server stores the column as given, including a stored 0).
  const cooldownRaw = Number(draft.cooldown);
  const cooldown =
    draft.cooldown.trim() !== '' && Number.isFinite(cooldownRaw) && cooldownRaw >= 0
      ? cooldownRaw
      : DEFAULT_COOLDOWN_MINUTES;

  return {
    name: draft.name.trim(),
    description: draft.description.trim(),
    cooldown_minutes: cooldown,
    notify_email: draft.email,
    notify_slack: draft.slack,
    notify_discord: draft.discord,
    notify_teams: draft.teams,
    notify_webhook: draft.webhook,
    notify_pagerduty: draft.pagerduty,
    notify_opsgenie: draft.opsgenie ?? existing?.notify_opsgenie ?? false,
    email_recipients: draft.recipients.trim(),
    // An untouched masked field goes back as the mask, so the server keeps the
    // stored URL; a cleared field is sent as "" and the server stores the
    // empty string, which removes the override.
    slack_webhook_url: draft.slackUrl ?? existing?.slack_webhook_url ?? '',
    discord_webhook_url: draft.discordUrl ?? existing?.discord_webhook_url ?? '',
    webhook_url: draft.webhookUrl ?? existing?.webhook_url ?? '',
    escalation_enabled: draft.escalationEnabled ?? existing?.escalation_enabled ?? false,
    escalation_minutes: positiveInt(
      draft.escalationMinutes,
      existing?.escalation_minutes ?? 30,
    ),
    escalation_repeat: positiveInt(draft.escalationRepeat, existing?.escalation_repeat ?? 3),
    escalation_steps: draft.escalationSteps ?? existing?.escalation_steps ?? '',
    is_default: draft.isDefault ?? existing?.is_default ?? false,
  };
}

/** The draft the editor starts from, for a stored policy. */
export function draftFromPolicy(policy: Partial<AlertPolicy> | null): AlertPolicyDraft {
  return {
    name: policy?.name ?? '',
    description: policy?.description ?? '',
    cooldown: String(policy?.cooldown_minutes ?? DEFAULT_COOLDOWN_MINUTES),
    email: !!policy?.notify_email,
    slack: !!policy?.notify_slack,
    discord: !!policy?.notify_discord,
    teams: !!policy?.notify_teams,
    webhook: !!policy?.notify_webhook,
    pagerduty: !!policy?.notify_pagerduty,
    opsgenie: !!policy?.notify_opsgenie,
    recipients: policy?.email_recipients ?? '',
    slackUrl: policy?.slack_webhook_url ?? '',
    discordUrl: policy?.discord_webhook_url ?? '',
    webhookUrl: policy?.webhook_url ?? '',
    isDefault: !!policy?.is_default,
    escalationEnabled: !!policy?.escalation_enabled,
    escalationMinutes: String(policy?.escalation_minutes ?? 30),
    escalationRepeat: String(policy?.escalation_repeat ?? 3),
    escalationSteps: policy?.escalation_steps ?? '',
  };
}
