import { useState, useEffect, useMemo } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Mail,
  Webhook,
  MessageSquare,
  Send,
  CheckCircle2,
  AlertTriangle,
  Play,
  Plus,
  Trash2,
  Edit3,
  Power,
  PowerOff,
  Terminal,
  ShieldCheck,
} from 'lucide-react';
import { apiFetch, hasMinRole, SystemSetting, type MeResponse } from '@/lib/api';
import { cn, formatDateTime } from '@/lib/utils';
import {
  ircStatusTone,
  ircTestBlocker,
  ircTestBody,
  ircTestOmitsStoredSecret,
  joinedChannels,
  sendableServers,
  statusIntervalMinutes,
  statusIntervalSeconds,
  type IrcTone,
} from '@/lib/irc';
import { StickySaveBar } from '@/components/ui/sticky-save-bar';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { useToast } from '@/components/ui/toast';
import { ColumnDef } from '@tanstack/react-table';
import { Input } from '@/components/ui/input';
import { Field } from '@/components/ui/field';
import { Select, Textarea } from '@/components/ui/input';
import { Button } from '@/components/ui/button';

type IntegrationsSubTab = 'smtp' | 'webhooks' | 'irc';

interface SmtpTraceStep {
  step: string;
  detail?: string;
  response?: string;
  status: 'ok' | 'skipped' | 'fail';
  error?: string;
  hint?: string;
  duration_ms: number;
}

interface SmtpTestResponse {
  success: boolean;
  message: string;
  trace?: SmtpTraceStep[];
  total_ms?: number;
  host?: string;
  port?: number;
  auth_method?: string;
  from?: string;
  to?: string;
}

interface IRCServer {
  id: number;
  name: string;
  server_host: string;
  server_port: number;
  use_tls: boolean;
  nick: string;
  username: string;
  real_name: string;
  server_password?: string;
  nickserv_password?: string;
  nickserv_identify?: boolean;
  sasl_enabled: boolean;
  auto_reconnect?: boolean;
  reconnect_delay?: number;
  sasl_username?: string;
  sasl_password?: string;
  enabled: boolean;
  status: string;
  last_connected?: string;
  last_error?: string;
  channels?: IRCChannel[];
}

interface IRCChannel {
  id: number;
  server_id: number;
  channel_name: string;
  channel_key?: string;
  chanserv_name?: string;
  chanserv_password?: string;
  chan_oper_pass?: string;
  admin_nicks?: string;
  auto_join: boolean;
  send_alerts: boolean;
  send_status: boolean;
  status_interval?: number;
  enabled: boolean;
  status?: string;
}

interface IRCCommand {
  id: number;
  command: string;
  description: string;
  response: string;
  command_type: string;
  enabled: boolean;
  admin_only: boolean;
}

const IRC_TONE_CLASS: Record<IrcTone, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  mute: 'bg-bg-panel text-text-dim',
};

const SMTP_KEYS = [
  'email_enabled',
  'smtp_host',
  'smtp_port',
  'smtp_username',
  'smtp_password',
  'smtp_from',
  'smtp_to',
] as const;

const WEBHOOK_KEYS = [
  'slack_webhook',
  'teams_webhook',
  'discord_webhook',
  'webhook_url',
  'webhook_secret',
  'pagerduty_routing_key',
  'opsgenie_api_key',
] as const;

export function IntegrationsWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  /*
   * The SMTP and webhook tabs read and write `/admin/api/settings`, which is
   * admin-only for every method, the read included. For any other role those
   * tabs could only show a refusal, so they are not offered: the page opens
   * on the IRC tab, whose command list every role may read.
   */
  const { data: me, isLoading: meLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  const requestedTab = searchParams.get('tab') as IntegrationsSubTab | null;
  const wantedTab: IntegrationsSubTab =
    requestedTab === 'smtp' || requestedTab === 'webhooks' || requestedTab === 'irc'
      ? requestedTab
      : 'smtp';
  // Nothing is rendered (and no admin-only request is made) until the role
  // is known; a deep link to the IRC tab needs no role to open.
  const activeTab: IntegrationsSubTab | null =
    wantedTab === 'irc' ? 'irc' : meLoading ? null : isAdmin ? wantedTab : 'irc';
  const adminTabTitle = meLoading ? 'Checking your role…' : 'Admin role required';
  // Only a tab the link asked for by name is worth a notice.
  const redirectedFromAdminTab = !meLoading && !isAdmin && requestedTab !== null && wantedTab !== 'irc';

  const setTab = (tab: IntegrationsSubTab) => {
    setSearchParams({ tab }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent">
            <Webhook className="h-3.5 w-3.5" />
            Configuration / Integrations
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            Integrations & Notification Channels
          </h1>
          <p className="text-xs text-text-dim mt-0.5">
            Configure outbound SMTP email with live protocol diagnostics, ChatOps/Incident Webhooks, and interactive IRC Bots.
          </p>
        </div>

        <div className="flex items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border self-start">
          <button
            type="button"
            onClick={() => setTab('smtp')}
            disabled={!isAdmin}
            title={isAdmin ? undefined : adminTabTitle}
            aria-pressed={activeTab === 'smtp'}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40',
              activeTab === 'smtp'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text'
            )}
          >
            <Mail className="h-3.5 w-3.5 text-accent" />
            Email / SMTP
          </button>
          <button
            type="button"
            onClick={() => setTab('webhooks')}
            disabled={!isAdmin}
            title={isAdmin ? undefined : adminTabTitle}
            aria-pressed={activeTab === 'webhooks'}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40',
              activeTab === 'webhooks'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text'
            )}
          >
            <Webhook className="h-3.5 w-3.5 text-accent" />
            Webhooks & PagerDuty
          </button>
          <button
            type="button"
            onClick={() => setTab('irc')}
            aria-pressed={activeTab === 'irc'}
            className={cn(
              'flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors',
              activeTab === 'irc'
                ? 'bg-bg-card text-text shadow-xs border border-border'
                : 'text-text-dim hover:text-text'
            )}
          >
            <MessageSquare className="h-3.5 w-3.5 text-accent" />
            IRC Bots
          </button>
        </div>
      </div>

      {redirectedFromAdminTab && (
        <p
          role="status"
          className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim"
        >
          Email and webhook settings need the admin role. Showing the IRC tab instead.
        </p>
      )}
      {activeTab === null && (
        <p role="status" className="p-6 text-center text-xs text-text-dim">
          Checking your role…
        </p>
      )}
      {activeTab === 'smtp' && <SmtpSubTab />}
      {activeTab === 'webhooks' && <WebhooksSubTab />}
      {activeTab === 'irc' && <IrcBotsSubTab />}
    </div>
  );
}

// ============================================================================
// SUB-TAB 1: EMAIL / SMTP + LIVE PROTOCOL DIAGNOSTICS
// ============================================================================
function SmtpSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: settingsList, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: () => apiFetch<SystemSetting[]>('/admin/api/settings'),
  });

  const serverMap = useMemo(() => {
    const m: Record<string, string> = {
      email_enabled: 'false',
      smtp_host: '',
      smtp_port: '587',
      smtp_username: '',
      smtp_password: '',
      smtp_from: '',
      smtp_to: '',
    };
    for (const s of settingsList ?? []) {
      if ((SMTP_KEYS as readonly string[]).includes(s.key)) {
        m[s.key] = s.value ?? '';
      }
    }
    return m;
  }, [settingsList]);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [testToOverride, setTestToOverride] = useState('');
  const [smtpDiag, setSmtpDiag] = useState<SmtpTestResponse | null>(null);

  useEffect(() => {
    setDraft(serverMap);
  }, [serverMap]);

  const dirtyKeys = useMemo(() => {
    return SMTP_KEYS.filter((k) => (draft[k] ?? '') !== (serverMap[k] ?? ''));
  }, [draft, serverMap]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload: SystemSetting[] = dirtyKeys.map((key) => ({
        key,
        value: draft[key] ?? '',
        category: 'notifications',
        is_secret: key === 'smtp_password',
      }));
      return apiFetch<{ message?: string; warnings?: string[] }>('/admin/api/settings', {
        method: 'POST',
        body: payload,
      });
    },
    onSuccess: (res) => {
      const warns = res?.warnings;
      if (warns && warns.length > 0) {
        toast({ title: 'SMTP settings saved with warnings', description: warns.join('; '), variant: 'info' });
      } else {
        toast({ title: 'SMTP settings saved', variant: 'success' });
      }
      queryClient.invalidateQueries({ queryKey: ['settings'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to save SMTP settings', description: err.message, variant: 'error' });
    },
  });

  const testMutation = useMutation({
    mutationFn: async () => {
      return apiFetch<SmtpTestResponse>('/admin/api/settings/test-email', {
        method: 'POST',
        body: testToOverride.trim() ? { to: testToOverride.trim() } : {},
      });
    },
    onSuccess: (res) => {
      if (res) {
        setSmtpDiag(res);
        if (res.success) {
          toast({ title: 'Test email accepted', description: res.message, variant: 'success' });
        } else {
          toast({ title: 'SMTP test failed', description: res.message, variant: 'error' });
        }
      }
    },
    onError: (err: Error) => {
      toast({ title: 'SMTP test error', description: err.message, variant: 'error' });
    },
  });

  if (isLoading) {
    return (
      <div className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
        Loading SMTP configuration…
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pb-12">
      {/* Left: SMTP Settings Form */}
      <div className="lg:col-span-7 rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-semibold text-text">SMTP Server Configuration</h2>
            <p className="text-xs text-text-dim">
              Supports implicit TLS (port 465) and STARTTLS (port 587/25) with automatic PLAIN/LOGIN negotiation.
            </p>
          </div>
          <label className="flex items-center gap-2 cursor-pointer">
            <span className="text-xs font-medium text-text">Enable Email</span>
            <button
              type="button"
              role="switch"
              // The switch's own content is an unlabelled knob, and a
              // wrapping <label> does not name a <button> — so the name has
              // to be given here.
              aria-label="Enable Email"
              aria-checked={draft.email_enabled === 'true'}
              onClick={() =>
                setDraft((prev) => ({
                  ...prev,
                  email_enabled: prev.email_enabled === 'true' ? 'false' : 'true',
                }))
              }
              className={cn(
                'relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors',
                draft.email_enabled === 'true' ? 'bg-accent' : 'bg-bg-hover'
              )}
            >
              <span
                className={cn(
                  'pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow transition',
                  draft.email_enabled === 'true' ? 'translate-x-4' : 'translate-x-0'
                )}
              />
            </button>
          </label>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="sm:col-span-2">
            <Field label="SMTP Host">
              <Input mono
                type="text"
                value={draft.smtp_host ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, smtp_host: e.target.value }))}
                placeholder="smtp.example.com"
               
              />
            </Field>
          </div>
          <div>
            <Field label="Port">
              <input
                type="number"
                min={1}
                max={65535}
                value={draft.smtp_port ?? '587'}
                onChange={(e) => setDraft((prev) => ({ ...prev, smtp_port: e.target.value }))}
                className="w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
              />
            </Field>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <Field label="SMTP Username">
              <Input mono
                type="text"
                value={draft.smtp_username ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, smtp_username: e.target.value }))}
                placeholder="alerts@example.com"
               
              />
            </Field>
          </div>
          <div>
                        <Field
              label={
                <>
                  SMTP Password <span className="text-text-faint">(Encrypted at rest)</span>
                </>
              }
            >
            <Input mono
              type="password"
              value={draft.smtp_password ?? ''}
              onChange={(e) => setDraft((prev) => ({ ...prev, smtp_password: e.target.value }))}
              placeholder="Leave ******** to keep stored secret"
             
            />
            </Field>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <Field label="Sender Address (MAIL FROM)">
              <Input mono
                type="email"
                value={draft.smtp_from ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, smtp_from: e.target.value }))}
                placeholder="fwmon@example.com"
               
              />
            </Field>
          </div>
          <div>
            <Field label="Default Recipients (To)">
              <input
                type="text"
                value={draft.smtp_to ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, smtp_to: e.target.value }))}
                placeholder="noc@example.com, ops@example.com"
                className="w-full rounded-md border border-border bg-bg-panel px-3 py-2 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
              />
            </Field>
          </div>
        </div>
      </div>

      {/* Right: Live SMTP Protocol Diagnostics */}
      <div className="lg:col-span-5 rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="border-b border-border pb-3">
          <h2 className="text-sm font-semibold text-text flex items-center gap-2">
            <Terminal className="h-4 w-4 text-accent" />
            Live SMTP Protocol Diagnostics
          </h2>
          <p className="text-xs text-text-dim mt-0.5">
            Executes a stepped SMTP session (CONNECT → EHLO → STARTTLS → AUTH → MAIL FROM → RCPT TO → DATA) using saved credentials.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <input
            type="email"
            value={testToOverride}
            onChange={(e) => setTestToOverride(e.target.value)}
            placeholder="Optional recipient override (uses saved To if blank)"
            className="flex-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
          />
          <button
            type="button"
            disabled={testMutation.isPending}
            onClick={() => testMutation.mutate()}
            className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            {testMutation.isPending ? 'Dialing…' : 'Send Test'}
          </button>
        </div>

        {smtpDiag && (
          <div className="space-y-3">
            <div
              className={cn(
                'rounded-lg border p-3 text-xs flex items-start gap-2',
                smtpDiag.success
                  ? 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text'
                  : 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text'
              )}
            >
              {smtpDiag.success ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              )}
              <div>
                <div className="font-semibold">{smtpDiag.message}</div>
                {smtpDiag.total_ms !== undefined && (
                  <div className="text-[11px] opacity-85 mt-0.5">
                    Total time: {smtpDiag.total_ms}ms • Auth: {smtpDiag.auth_method}
                  </div>
                )}
                {/* The session that was attempted: where, from whom, to whom. */}
                {(smtpDiag.host || smtpDiag.from || smtpDiag.to) && (
                  <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 font-mono text-[11px] opacity-85">
                    <dt>Host</dt>
                    <dd className="break-all">
                      {smtpDiag.host || '—'}
                      {smtpDiag.port ? `:${smtpDiag.port}` : ''}
                    </dd>
                    <dt>From</dt>
                    <dd className="break-all">{smtpDiag.from || '—'}</dd>
                    <dt>To</dt>
                    <dd className="break-all">{smtpDiag.to || '—'}</dd>
                  </dl>
                )}
              </div>
            </div>

            {smtpDiag.trace && smtpDiag.trace.length > 0 && (
              <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                {smtpDiag.trace.map((step, i) => (
                  <div
                    key={i}
                    className="rounded-md border border-border bg-bg-panel px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold uppercase text-text">
                        {step.step}
                      </span>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[10px] text-text-faint">{step.duration_ms}ms</span>
                        <span
                          className={cn(
                            'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                            step.status === 'ok'
                              ? 'bg-sig-ok/15 text-sig-ok-text'
                              : step.status === 'fail'
                                ? 'bg-sig-crit/15 text-sig-crit-text'
                                : 'bg-bg-card text-text-faint'
                          )}
                        >
                          {step.status}
                        </span>
                      </div>
                    </div>
                    {step.detail && <div className="text-[11px] text-text-dim mt-0.5">{step.detail}</div>}
                    {step.response && (
                      <div className="text-[11px] font-mono text-text-faint mt-0.5">{step.response}</div>
                    )}
                    {step.error && (
                      <div className="text-[11px] font-mono text-sig-crit-text mt-1">{step.error}</div>
                    )}
                    {step.hint && (
                      <div className="mt-1.5 rounded border border-sig-warn/30 bg-sig-warn/10 p-2 text-[11px] text-sig-warn-text">
                        {step.hint}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <StickySaveBar
        isDirty={dirtyKeys.length > 0}
        dirtyCount={dirtyKeys.length}
        isSaving={saveMutation.isPending}
        onSave={() => saveMutation.mutate()}
        onDiscard={() => setDraft(serverMap)}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 2: WEBHOOKS, SLACK, TEAMS, DISCORD & PAGERDUTY
// ============================================================================
function WebhooksSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: settingsList, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: () => apiFetch<SystemSetting[]>('/admin/api/settings'),
  });

  const serverMap = useMemo(() => {
    const m: Record<string, string> = {};
    for (const k of WEBHOOK_KEYS) m[k] = '';
    for (const s of settingsList ?? []) {
      if ((WEBHOOK_KEYS as readonly string[]).includes(s.key)) {
        m[s.key] = s.value ?? '';
      }
    }
    return m;
  }, [settingsList]);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [testingChannel, setTestingChannel] = useState<string | null>(null);

  useEffect(() => {
    setDraft(serverMap);
  }, [serverMap]);

  const dirtyKeys = useMemo(() => {
    return WEBHOOK_KEYS.filter((k) => (draft[k] ?? '') !== (serverMap[k] ?? ''));
  }, [draft, serverMap]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const secretSet = new Set(['webhook_secret', 'pagerduty_routing_key', 'opsgenie_api_key']);
      const payload: SystemSetting[] = dirtyKeys.map((key) => ({
        key,
        value: draft[key] ?? '',
        category: 'notifications',
        is_secret: secretSet.has(key),
      }));
      return apiFetch('/admin/api/settings', {
        method: 'POST',
        body: payload,
      });
    },
    onSuccess: () => {
      toast({ title: 'Webhook & incident settings saved', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to save webhook settings', description: err.message, variant: 'error' });
    },
  });

  const runWebhookTest = async (type: string, url?: string) => {
    setTestingChannel(type);
    try {
      const res = await apiFetch<{ success: boolean; message: string }>('/admin/api/settings/test-webhook', {
        method: 'POST',
        body: { type, url: url || '' },
      });
      if (res?.success) {
        toast({ title: 'Webhook test succeeded', description: res.message, variant: 'success' });
      } else {
        toast({
          title: 'Webhook test failed',
          description: res?.message || 'Remote endpoint rejected test',
          variant: 'error',
        });
      }
    } catch (err) {
      toast({
        title: 'Webhook test error',
        description: err instanceof Error ? err.message : 'Error testing webhook',
        variant: 'error',
      });
    } finally {
      setTestingChannel(null);
    }
  };

  if (isLoading) {
    return (
      <div className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
        Loading webhook channels…
      </div>
    );
  }

  const chatChannels = [
    {
      key: 'slack_webhook',
      label: 'Slack Incoming Webhook URL',
      placeholder: 'https://hooks.slack.com/services/...',
    },
    {
      key: 'teams_webhook',
      label: 'Microsoft Teams Webhook URL',
      placeholder: 'https://outlook.office.com/webhook/...',
    },
    {
      key: 'discord_webhook',
      label: 'Discord Webhook URL',
      placeholder: 'https://discord.com/api/webhooks/...',
    },
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pb-12">
      {/* ChatOps Webhooks */}
      <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="border-b border-border pb-3">
          <h2 className="text-sm font-semibold text-text">ChatOps Channels (Slack, Teams, Discord)</h2>
          <p className="text-xs text-text-dim mt-0.5">
            Default webhook URLs used when a Notification Profile routes to Slack, Teams, or Discord without a custom URL override.
          </p>
        </div>

        {chatChannels.map((ch) => (
          <div key={ch.key}>
            <Field label={ch.label}>
              <div className="flex items-center gap-2">
                <input
                  type="url"
                  value={draft[ch.key] ?? ''}
                  onChange={(e) => setDraft((prev) => ({ ...prev, [ch.key]: e.target.value }))}
                  placeholder={ch.placeholder}
                  className="flex-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
                />
                <button
                  type="button"
                  disabled={testingChannel === ch.key}
                  onClick={() => runWebhookTest(ch.key, draft[ch.key])}
                  className="flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
                >
                  <Play className="h-3 w-3 text-accent" />
                  {testingChannel === ch.key ? 'Testing…' : 'Test'}
                </button>
              </div>
            </Field>
          </div>
        ))}
      </div>

      {/* Signed Generic Webhook & Incident Paging */}
      <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="border-b border-border pb-3">
          <h2 className="text-sm font-semibold text-text flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-accent" />
            Signed Generic Webhook & Incident Response
          </h2>
          <p className="text-xs text-text-dim mt-0.5">
            HMAC-SHA256 signed JSON webhook (`X-FirewallMon-Signature`) plus PagerDuty Events v2 and Opsgenie Alerts v2.
          </p>
        </div>

        <div>
          <Field label="Generic Webhook URL">
            <div className="flex items-center gap-2">
              <input
                type="url"
                value={draft.webhook_url ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, webhook_url: e.target.value }))}
                placeholder="https://api.example.com/fwmon/webhook"
                className="flex-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
              />
              <button
                type="button"
                disabled={testingChannel === 'webhook_url'}
                onClick={() => runWebhookTest('webhook_url', draft.webhook_url)}
                className="flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
              >
                <Play className="h-3 w-3 text-accent" />
                Test
              </button>
            </div>
          </Field>
        </div>

        <div>
                    <Field
            label={
              <>
                Webhook HMAC Signing Secret <span className="text-text-faint">(Encrypted at rest)</span>
              </>
            }
          >
          <input
            type="password"
            value={draft.webhook_secret ?? ''}
            onChange={(e) => setDraft((prev) => ({ ...prev, webhook_secret: e.target.value }))}
            placeholder="Leave ******** to keep stored secret"
            className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
          />
          </Field>
        </div>

        <div className="pt-2 border-t border-border space-y-3">
          <div>
                        <Field
              label={
                <>
                  PagerDuty Events v2 Routing Key <span className="text-text-faint">(Encrypted at rest)</span>
                </>
              }
            >
            <div className="flex items-center gap-2">
              <input
                type="password"
                value={draft.pagerduty_routing_key ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, pagerduty_routing_key: e.target.value }))}
                placeholder="32-char integration key"
                className="flex-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
              />
              <button
                type="button"
                disabled={testingChannel === 'pagerduty'}
                onClick={() => runWebhookTest('pagerduty')}
                className="flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
              >
                <Play className="h-3 w-3 text-accent" />
                Test PD
              </button>
            </div>
            </Field>
          </div>

          <div>
                        <Field
              label={
                <>
                  Opsgenie API Key <span className="text-text-faint">(Encrypted at rest)</span>
                </>
              }
            >
            <div className="flex items-center gap-2">
              <input
                type="password"
                value={draft.opsgenie_api_key ?? ''}
                onChange={(e) => setDraft((prev) => ({ ...prev, opsgenie_api_key: e.target.value }))}
                placeholder="GenieKey ..."
                className="flex-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
              />
              <button
                type="button"
                disabled={testingChannel === 'opsgenie'}
                onClick={() => runWebhookTest('opsgenie')}
                className="flex items-center gap-1 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
              >
                <Play className="h-3 w-3 text-accent" />
                Test OG
              </button>
            </div>
            </Field>
          </div>
        </div>
      </div>

      <StickySaveBar
        isDirty={dirtyKeys.length > 0}
        dirtyCount={dirtyKeys.length}
        isSaving={saveMutation.isPending}
        onSave={() => saveMutation.mutate()}
        onDiscard={() => setDraft(serverMap)}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 3: IRC BOTS (SERVERS, CHANNELS, COMMANDS, SEND MESSAGE)
// ============================================================================
function IrcBotsSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  /*
   * The role the server demands, per route (cmd/api/main.go RequireRole):
   *
   *   - /admin/api/irc/servers, /servers/:id, /servers/test and
   *     /admin/api/irc/channels, /channels/:id are admin-only for EVERY
   *     method, the reads included (they expose credential material);
   *   - connect / disconnect, send and the commands' create / update /
   *     delete are ordinary mutations: operator;
   *   - GET /admin/api/irc/commands is a read: viewer.
   */
  const { data: me, isLoading: meLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const isAdmin = me?.role === 'admin';
  const canOperate = hasMinRole(me?.role, 'operator');
  const adminTitle = meLoading ? 'Checking your role…' : 'Admin role required';
  const operatorTitle = meLoading ? 'Checking your role…' : 'Operator role required';

  const {
    data: serversList,
    isLoading,
    isError: serversError,
    error: serversErrorDetail,
    refetch: refetchServers,
  } = useQuery({
    queryKey: ['irc-servers'],
    queryFn: () => apiFetch<IRCServer[]>('/admin/api/irc/servers'),
    // Admin-only, the read included: any other role would only earn a 403.
    enabled: isAdmin,
    refetchInterval: 15_000,
  });

  const {
    data: channelsList,
    isLoading: channelsLoading,
    isError: channelsError,
    error: channelsErrorDetail,
    refetch: refetchChannels,
  } = useQuery({
    queryKey: ['irc-channels'],
    queryFn: () => apiFetch<IRCChannel[]>('/admin/api/irc/channels'),
    enabled: isAdmin,
    // The join state changes as the bot connects: the Send picker offers
    // only joined channels, so it has to follow.
    refetchInterval: 15_000,
  });

  const {
    data: commandsList,
    isLoading: commandsLoading,
    isError: commandsError,
    error: commandsErrorDetail,
    refetch: refetchCommands,
  } = useQuery({
    queryKey: ['irc-commands'],
    queryFn: () => apiFetch<IRCCommand[]>('/admin/api/irc/commands'),
  });

  const servers = serversList ?? [];
  const channels = channelsList ?? [];
  const commands = commandsList ?? [];

  const [serverDrawerOpen, setServerDrawerOpen] = useState(false);
  const [editingServer, setEditingServer] = useState<Partial<IRCServer>>({
    name: '',
    server_host: '',
    server_port: 6697,
    use_tls: true,
    nick: 'fwmon-bot',
    username: 'fwmon',
    real_name: 'Firewall Monitor Bot',
    sasl_enabled: false,
    nickserv_identify: false,
    auto_reconnect: true,
    reconnect_delay: 30,
    enabled: true,
  });

  const [channelDrawerOpen, setChannelDrawerOpen] = useState(false);
  const [editingChannel, setEditingChannel] = useState<Partial<IRCChannel>>({});
  const [channelToDelete, setChannelToDelete] = useState<IRCChannel | null>(null);
  const [commandDrawerOpen, setCommandDrawerOpen] = useState(false);
  const [editingCommand, setEditingCommand] = useState<Partial<IRCCommand>>({});
  const [commandToDelete, setCommandToDelete] = useState<IRCCommand | null>(null);

  const [sendServerId, setSendServerId] = useState<number>(0);
  const [sendTarget, setSendTarget] = useState('');
  const [sendMessageText, setSendMessageText] = useState('');

  const saveServerMutation = useMutation({
    mutationFn: async () => {
      if (editingServer.id) {
        // The detail row arrives with its preloaded `channels` association;
        // UpdateIRCServer binds into a map and would try to write a column that
        // does not exist on irc_servers.
        const { channels: _channels, ...server } = editingServer;
        void _channels;
        return apiFetch(`/admin/api/irc/servers/${editingServer.id}`, {
          method: 'PUT',
          body: server,
        });
      }
      return apiFetch('/admin/api/irc/servers', {
        method: 'POST',
        body: editingServer,
      });
    },
    onSuccess: () => {
      toast({ title: editingServer.id ? 'IRC Server updated' : 'IRC Server created', variant: 'success' });
      setServerDrawerOpen(false);
      queryClient.invalidateQueries({ queryKey: ['irc-servers'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to save IRC server', description: err.message, variant: 'error' });
    },
  });

  /*
   * Test the connection WITHOUT saving.
   *
   * The handler dials with the values in the request and answers 200 with
   * `{ success, message }` either way; a refused host or port is a 400.
   * The result is kept next to the form, not only in a toast: the message
   * of a failed registration is the thing the operator needs to read.
   */
  const [serverTest, setServerTest] = useState<{ success: boolean; message: string } | null>(null);
  const testServerMutation = useMutation({
    mutationFn: async () =>
      apiFetch<{ success?: boolean; message?: string }>('/admin/api/irc/servers/test', {
        method: 'POST',
        body: ircTestBody(editingServer),
      }),
    onSuccess: (res) => {
      setServerTest({
        success: res?.success === true,
        message: res?.message || (res?.success ? 'Connection successful' : 'Connection failed'),
      });
    },
    onError: (err: Error) => {
      setServerTest({ success: false, message: err.message });
    },
  });
  const serverTestBlocker = ircTestBlocker(editingServer);
  const openServerDrawer = (server: Partial<IRCServer>) => {
    setEditingServer(server);
    setServerTest(null);
    testServerMutation.reset();
    setServerDrawerOpen(true);
  };

  const toggleConnectionMutation = useMutation({
    mutationFn: async ({ id, action }: { id: number; action: 'connect' | 'disconnect' }) =>
      apiFetch(`/admin/api/irc/servers/${id}/${action}`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'IRC bot state updated', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['irc-servers'] });
    },
    onError: (err: Error) => {
      toast({ title: 'IRC connection action failed', description: err.message, variant: 'error' });
    },
  });

  const [serverToDelete, setServerToDelete] = useState<IRCServer | null>(null);
  const deleteServerMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/irc/servers/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'IRC server deleted', variant: 'info' });
      setServerToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['irc-servers'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Delete failed', description: err.message, variant: 'error' });
    },
  });

  const saveChannelMutation = useMutation({
    mutationFn: async () => {
      // `status`/`joined_at`/timestamps are runtime state written by the bot;
      // the server's map-binding update does not drop them, so echoing a stale
      // fetch-time value would clobber it.
      const {
        id,
        status: _status,
        joined_at: _joinedAt,
        created_at: _createdAt,
        updated_at: _updatedAt,
        ...body
      } = editingChannel as Partial<IRCChannel> & {
        status?: string;
        joined_at?: string | null;
        created_at?: string;
        updated_at?: string;
      };
      void _status;
      void _joinedAt;
      void _createdAt;
      void _updatedAt;
      if (!body.server_id) throw new Error('Select a server for this channel');
      if (!body.channel_name?.trim()) throw new Error('Channel name is required');
      const payload = { ...body, channel_name: body.channel_name.trim() };
      if (id) {
        return apiFetch(`/admin/api/irc/channels/${id}`, { method: 'PUT', body: payload });
      }
      return apiFetch('/admin/api/irc/channels', { method: 'POST', body: payload });
    },
    onSuccess: () => {
      toast({ title: editingChannel.id ? 'Channel updated' : 'Channel added', variant: 'success' });
      setChannelDrawerOpen(false);
      setEditingChannel({});
      queryClient.invalidateQueries({ queryKey: ['irc-channels'] });
      queryClient.invalidateQueries({ queryKey: ['irc-servers'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not save channel', description: err.message, variant: 'error' }),
  });

  const deleteChannelMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/irc/channels/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'Channel deleted', variant: 'info' });
      setChannelToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['irc-channels'] });
      queryClient.invalidateQueries({ queryKey: ['irc-servers'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not delete channel', description: err.message, variant: 'error' }),
  });

  const saveCommandMutation = useMutation({
    mutationFn: async () => {
      const {
        id,
        created_at: _createdAt,
        updated_at: _updatedAt,
        ...body
      } = editingCommand as Partial<IRCCommand> & { created_at?: string; updated_at?: string };
      void _createdAt;
      void _updatedAt;
      if (!body.command?.trim()) throw new Error('Command trigger is required (e.g. !status)');
      const payload = {
        ...body,
        command: body.command.trim(),
        command_type: body.command_type || 'static',
      };
      if (id) {
        return apiFetch(`/admin/api/irc/commands/${id}`, { method: 'PUT', body: payload });
      }
      return apiFetch('/admin/api/irc/commands', { method: 'POST', body: payload });
    },
    onSuccess: () => {
      toast({ title: editingCommand.id ? 'Command updated' : 'Command added', variant: 'success' });
      setCommandDrawerOpen(false);
      setEditingCommand({});
      queryClient.invalidateQueries({ queryKey: ['irc-commands'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not save command', description: err.message, variant: 'error' }),
  });

  const deleteCommandMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/irc/commands/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'Command deleted', variant: 'info' });
      setCommandToDelete(null);
      queryClient.invalidateQueries({ queryKey: ['irc-commands'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not delete command', description: err.message, variant: 'error' }),
  });

  const sendIrcMutation = useMutation({
    mutationFn: async () =>
      apiFetch('/admin/api/irc/send', {
        method: 'POST',
        body: {
          server_id: activeSendServerId,
          channel: activeSendTarget,
          message: sendMessageText,
        },
      }),
    onSuccess: () => {
      toast({ title: 'IRC message dispatched', variant: 'success' });
      setSendMessageText('');
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to send IRC message', description: err.message, variant: 'error' });
    },
  });

  const serverCols = useMemo<ColumnDef<IRCServer, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Server',
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="font-semibold text-text">{row.original.name}</div>
            <div className="text-[11px] font-mono text-text-dim">
              {row.original.server_host}:{row.original.server_port}{' '}
              {row.original.use_tls ? '(TLS)' : '(no TLS)'}
            </div>
            {/* The server's channels and their join state. */}
            {(row.original.channels ?? []).length > 0 && (
              <div className="mt-1 flex flex-wrap gap-1">
                {(row.original.channels ?? []).map((ch) => (
                  <span
                    key={ch.id}
                    className={cn(
                      'rounded px-1.5 py-0.5 font-mono text-[10px]',
                      IRC_TONE_CLASS[ircStatusTone(ch.status)],
                    )}
                  >
                    {ch.channel_name}
                    {ch.status ? ` · ${ch.status}` : ''}
                  </span>
                ))}
              </div>
            )}
            {/* Why the server is in the error state. */}
            {row.original.last_error ? (
              <div className="mt-1 break-words text-[11px] text-sig-crit-text">
                Error: {row.original.last_error}
              </div>
            ) : null}
          </div>
        ),
      },
      {
        accessorKey: 'nick',
        header: 'Bot Nick',
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.nick}</span>,
      },
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <div>
            <span
              className={cn(
                'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                IRC_TONE_CLASS[ircStatusTone(row.original.status)],
              )}
            >
              {row.original.status || (row.original.enabled ? 'disconnected' : 'disabled')}
            </span>
            {row.original.last_connected &&
            !row.original.last_connected.startsWith('0001-') ? (
              <div className="mt-0.5 font-mono text-[10px] text-text-faint">
                last connected {formatDateTime(row.original.last_connected)}
              </div>
            ) : null}
          </div>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1.5">
            {row.original.status === 'connected' ? (
              <button
                type="button"
                disabled={!canOperate}
                title={canOperate ? undefined : operatorTitle}
                onClick={() => toggleConnectionMutation.mutate({ id: row.original.id, action: 'disconnect' })}
                className="flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:cursor-not-allowed disabled:opacity-40"
              >
                <PowerOff className="h-3 w-3" /> Disconnect
              </button>
            ) : (
              <button
                type="button"
                disabled={!canOperate}
                title={canOperate ? undefined : operatorTitle}
                onClick={() => toggleConnectionMutation.mutate({ id: row.original.id, action: 'connect' })}
                className="flex items-center gap-1 rounded border border-sig-ok/40 bg-sig-ok/10 px-2 py-1 text-[11px] text-sig-ok-text disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Power className="h-3 w-3" /> Connect
              </button>
            )}
            <Button
              variant="icon"
              type="button"
              disabled={!isAdmin}
              aria-label={`Edit IRC server ${row.original.name}`}
              title={isAdmin ? 'Edit this server' : adminTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              onClick={() => openServerDrawer(row.original)}
            >
              <Edit3 className="h-3.5 w-3.5" />
            </Button>
            <Button
              variant="danger-icon"
              type="button"
              disabled={!isAdmin}
              aria-label={`Delete IRC server ${row.original.name}`}
              title={isAdmin ? 'Delete this server' : adminTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              onClick={() => setServerToDelete(row.original)}
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ),
      },
    ],
    // openServerDrawer only calls state setters and the mutation's reset.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [toggleConnectionMutation, isAdmin, canOperate, adminTitle, operatorTitle]
  );

  const channelCols = useMemo<ColumnDef<IRCChannel, unknown>[]>(
    () => [
      {
        accessorKey: 'channel_name',
        header: 'Channel',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-semibold text-text">
              {row.original.channel_name}
            </div>
            {row.original.status && (
              <div className="text-[10px] uppercase text-text-faint">{row.original.status}</div>
            )}
          </div>
        ),
      },
      {
        id: 'server',
        header: 'Server',
        cell: ({ row }) => (
          <span className="text-[11px] text-text-dim">
            {servers.find((s) => s.id === row.original.server_id)?.name ??
              `#${row.original.server_id}`}
          </span>
        ),
      },
      {
        id: 'routing',
        header: 'Routing',
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {row.original.send_alerts && (
              <span className="rounded bg-sig-crit/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-crit-text">
                alerts
              </span>
            )}
            {row.original.send_status && (
              <span className="rounded bg-accent/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-accent-text">
                status every {statusIntervalMinutes(row.original.status_interval)} min
              </span>
            )}
            {!row.original.send_alerts && !row.original.send_status && (
              <span className="text-[10px] text-text-faint">commands only</span>
            )}
          </div>
        ),
      },
      {
        id: 'auto_join',
        header: 'Auto-join',
        cell: ({ row }) => (
          <span className="font-mono text-[11px] text-text-dim">
            {row.original.auto_join ? 'yes' : 'no'}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1">
            <Button  variant="icon"
              type="button"
              disabled={!isAdmin}
              title={isAdmin ? 'Edit this channel' : adminTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              aria-label={`Edit ${row.original.channel_name}`}
              onClick={() => {
                setEditingChannel(row.original);
                setChannelDrawerOpen(true);
              }}
              
            >
              <Edit3 className="h-3.5 w-3.5" />
            </Button>
            <Button  variant="danger-icon"
              type="button"
              disabled={!isAdmin}
              title={isAdmin ? 'Delete this channel' : adminTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              aria-label={`Delete ${row.original.channel_name}`}
              onClick={() => setChannelToDelete(row.original)}
              
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ),
      },
    ],
    [servers, isAdmin, adminTitle],
  );

  const commandCols = useMemo<ColumnDef<IRCCommand, unknown>[]>(
    () => [
      {
        accessorKey: 'command',
        header: 'Command',
        cell: ({ row }) => (
          <div>
            <div className="font-mono text-xs font-semibold text-text">{row.original.command}</div>
            {row.original.description && (
              <div className="text-[10px] text-text-faint">{row.original.description}</div>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'command_type',
        header: 'Type',
        cell: ({ row }) => (
          <span className="rounded bg-bg-panel px-1.5 py-0.5 font-mono text-[10px] uppercase text-text-dim">
            {row.original.command_type || 'static'}
          </span>
        ),
      },
      {
        id: 'flags',
        header: 'Flags',
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {row.original.admin_only && (
              <span className="rounded bg-sig-warn/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-sig-warn-text">
                admin only
              </span>
            )}
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                row.original.enabled
                  ? 'bg-sig-ok/15 text-sig-ok-text'
                  : 'bg-bg-panel text-text-faint',
              )}
            >
              {row.original.enabled ? 'enabled' : 'disabled'}
            </span>
          </div>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1">
            <Button  variant="icon"
              type="button"
              disabled={!canOperate}
              title={canOperate ? 'Edit this command' : operatorTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              aria-label={`Edit ${row.original.command}`}
              onClick={() => {
                setEditingCommand(row.original);
                setCommandDrawerOpen(true);
              }}
              
            >
              <Edit3 className="h-3.5 w-3.5" />
            </Button>
            <Button  variant="danger-icon"
              type="button"
              disabled={!canOperate}
              title={canOperate ? 'Delete this command' : operatorTitle}
              className="disabled:cursor-not-allowed disabled:opacity-40"
              aria-label={`Delete ${row.original.command}`}
              onClick={() => setCommandToDelete(row.original)}
              
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        ),
      },
    ],
    [canOperate, operatorTitle],
  );

  /*
   * Where a message can go.
   *
   * Only a CONNECTED server can send, and only into a channel the bot has
   * JOINED: anything else is refused by the server after the click. The
   * pickers offer exactly those.
   */
  const connectedServers = sendableServers(servers);
  const activeSendServerId =
    connectedServers.find((srv) => srv.id === sendServerId)?.id ?? connectedServers[0]?.id ?? 0;
  const sendChannels = joinedChannels(channels, activeSendServerId);
  const activeSendTarget =
    sendChannels.find((c) => c.channel_name === sendTarget)?.channel_name ?? '';

  return (
    <div className="space-y-6">
      {!isAdmin ? (
        /*
          The server and channel lists are admin-only on the server, the
          reads included (they carry credential material), so they are not
          requested for another role. Connecting, disconnecting and sending
          all start from a row of those lists, so they are an admin's tools
          in this console; the command list below is open to every role.
        */
        <p
          role="status"
          className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim"
        >
          {meLoading
            ? 'Checking your role…'
            : 'IRC servers and channels carry credentials and are shown to admins only. The bot commands below can be managed by an operator.'}
        </p>
      ) : (
        <>
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-text">Configured IRC Servers</h2>
          <p className="text-xs text-text-dim">
            Manage IRC bot connections, channels ({channels.length}), and interactive commands ({commands.length}).
          </p>
        </div>
        <button
          type="button"
          disabled={!isAdmin}
          title={isAdmin ? 'Add an IRC server' : adminTitle}
          onClick={() =>
            openServerDrawer({
              name: '',
              server_host: '',
              server_port: 6697,
              use_tls: true,
              nick: 'fwmon-bot',
              username: 'fwmon',
              real_name: 'Firewall Monitor Bot',
              sasl_enabled: false,
              nickserv_identify: false,
              auto_reconnect: true,
              reconnect_delay: 30,
              enabled: true,
            })
          }
          className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <Plus className="h-3.5 w-3.5" />
          Add IRC Server
        </button>
      </div>

      <ResponsiveDataView
        data={servers}
        columns={serverCols}
        isLoading={isLoading}
        isError={serversError}
        error={serversErrorDetail}
        onRetry={() => void refetchServers()}
        emptyTitle="No IRC servers configured."
        emptyDescription={'Use "Add IRC Server" to create one.'}
        renderMobileCard={(srv) => (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-text">{srv.name}</span>
              <span
                className={cn(
                  'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                  IRC_TONE_CLASS[ircStatusTone(srv.status)],
                )}
              >
                {srv.status || 'disconnected'}
              </span>
            </div>
            <div className="text-xs font-mono text-text-dim">
              {srv.server_host}:{srv.server_port} • Nick: {srv.nick}
            </div>
            {srv.last_error ? (
              <div className="break-words text-[11px] text-sig-crit-text">
                Error: {srv.last_error}
              </div>
            ) : null}
          </div>
        )}
      />

      {/* Quick Send Message Card */}
      {servers.length > 0 && (
        <div className="rounded-xl border border-border bg-bg-card p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-text-dim">
            Send Direct IRC Message
          </h3>
          {connectedServers.length === 0 ? (
            <p className="text-xs text-text-dim">
              No server is connected. Connect a server to send a message through it.
            </p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <Select
                className="rounded-md px-3 py-1.5"
                aria-label="Server to send through"
                value={activeSendServerId}
                onChange={(e) => {
                  setSendServerId(Number(e.target.value));
                  setSendTarget('');
                }}
              >
                {connectedServers.map((srv) => (
                  <option key={srv.id} value={srv.id}>
                    {srv.name} ({srv.server_host})
                  </option>
                ))}
              </Select>
              <Select
                className="rounded-md px-3 py-1.5"
                aria-label="Channel to send to"
                value={activeSendTarget}
                onChange={(e) => setSendTarget(e.target.value)}
              >
                <option value="">
                  {channelsError
                    ? 'Channels could not be loaded'
                    : sendChannels.length === 0
                      ? 'No joined channel on this server'
                      : 'Select a channel…'}
                </option>
                {sendChannels.map((c) => (
                  <option key={c.id} value={c.channel_name}>
                    {c.channel_name}
                  </option>
                ))}
              </Select>
              <input
                type="text"
                aria-label="Message text"
                value={sendMessageText}
                onChange={(e) => setSendMessageText(e.target.value)}
                placeholder="Message text..."
                className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text"
              />
              <button
                type="button"
                disabled={
                  !canOperate ||
                  !activeSendServerId ||
                  !activeSendTarget ||
                  !sendMessageText.trim() ||
                  sendIrcMutation.isPending
                }
                title={canOperate ? undefined : operatorTitle}
                onClick={() => sendIrcMutation.mutate()}
                className="flex items-center justify-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                Send to Channel
              </button>
            </div>
          )}
        </div>
      )}

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-text">IRC Channels ({channels.length})</h2>
            <p className="text-xs text-text-dim">
              Join policy, alert/status routing and admin nicks per channel.
            </p>
          </div>
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Add a channel' : adminTitle}
            onClick={() => {
              setEditingChannel({
                server_id: servers[0]?.id,
                auto_join: true,
                send_alerts: true,
                send_status: false,
                status_interval: 300,
                enabled: true,
              });
              setChannelDrawerOpen(true);
            }}
            className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Channel
          </button>
        </div>
        <ResponsiveDataView
          data={channels}
          columns={channelCols}
          isLoading={channelsLoading}
          isError={channelsError}
          error={channelsErrorDetail}
          onRetry={() => void refetchChannels()}
          emptyTitle="No IRC channels configured."
          emptyDescription="Add a channel to route alerts or expose commands."
          renderMobileCard={(c) => (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-text">{c.channel_name}</span>
                <span className="text-[10px] uppercase text-text-faint">
                  {c.auto_join ? 'auto-join' : 'manual'}
                </span>
              </div>
              <div className="text-[11px] text-text-dim">
                {servers.find((s) => s.id === c.server_id)?.name ?? `#${c.server_id}`}
              </div>
            </div>
          )}
        />
      </section>

        </>
      )}

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-text">IRC Commands ({commands.length})</h2>
            <p className="text-xs text-text-dim">
              Chat commands the bot answers; admin-only commands require a nick in the channel's
              admin list.
            </p>
          </div>
          <button
            type="button"
            disabled={!canOperate}
            title={canOperate ? 'Add a command' : operatorTitle}
            onClick={() => {
              setEditingCommand({ command_type: 'static', enabled: true, admin_only: false });
              setCommandDrawerOpen(true);
            }}
            className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Command
          </button>
        </div>
        <ResponsiveDataView
          data={commands}
          columns={commandCols}
          isLoading={commandsLoading}
          isError={commandsError}
          error={commandsErrorDetail}
          onRetry={() => void refetchCommands()}
          emptyTitle="No IRC commands configured."
          emptyDescription="The bot still answers built-in commands."
          renderMobileCard={(c) => (
            <div className="flex items-center justify-between">
              <div>
                <div className="font-mono text-xs font-semibold text-text">{c.command}</div>
                <div className="text-[11px] text-text-dim">{c.description || c.command_type}</div>
              </div>
              <span className="text-[10px] uppercase text-text-faint">
                {c.enabled ? 'on' : 'off'}
              </span>
            </div>
          )}
        />
      </section>

      <SlideOverDrawer
        open={serverDrawerOpen}
        onOpenChange={setServerDrawerOpen}
        title={editingServer.id ? `Edit IRC Server: ${editingServer.name}` : 'New IRC Server'}
        subtitle="Configure IRC connection, TLS, NickServ/SASL credentials, and command prefix."
        footer={
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button
              variant="secondary"
              type="button"
              className="mr-auto inline-flex items-center gap-1.5 disabled:cursor-not-allowed disabled:opacity-40"
              disabled={!isAdmin || Boolean(serverTestBlocker) || testServerMutation.isPending}
              title={
                !isAdmin
                  ? adminTitle
                  : serverTestBlocker ?? 'Dial the server with these values, without saving'
              }
              onClick={() => {
                setServerTest(null);
                testServerMutation.mutate();
              }}
            >
              <Play className="h-3 w-3" aria-hidden="true" />
              {testServerMutation.isPending ? 'Testing…' : 'Test connection'}
            </Button>
            <Button  variant="secondary"
              type="button"
              onClick={() => setServerDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button  className="px-4"
              type="button"
              disabled={!isAdmin || saveServerMutation.isPending}
              title={isAdmin ? undefined : adminTitle}
              onClick={() => saveServerMutation.mutate()}
              
            >
              {saveServerMutation.isPending ? 'Saving…' : 'Save IRC Server'}
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <Field label="Server Name">
                <Input
                  type="text"
                  value={editingServer.name ?? ''}
                  onChange={(e) => setEditingServer((p) => ({ ...p, name: e.target.value }))}
                  placeholder="Internal IRC"
                 
                />
              </Field>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <Field label="Hostname">
                <Input mono
                  type="text"
                  value={editingServer.server_host ?? ''}
                  onChange={(e) => setEditingServer((p) => ({ ...p, server_host: e.target.value }))}
                  placeholder="irc.example.com"
                 
                />
              </Field>
            </div>
            <div>
              <Field label="Port">
                <Input mono
                  type="number"
                  value={editingServer.server_port ?? 6697}
                  onChange={(e) => setEditingServer((p) => ({ ...p, server_port: Number(e.target.value) }))}
                 
                />
              </Field>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <Field label="Bot Nick">
                <Input mono
                  type="text"
                  value={editingServer.nick ?? ''}
                  onChange={(e) => setEditingServer((p) => ({ ...p, nick: e.target.value }))}
                 
                />
              </Field>
            </div>
            <div>
              <Field label="Username">
                <Input mono
                  type="text"
                  value={editingServer.username ?? ''}
                  onChange={(e) => setEditingServer((p) => ({ ...p, username: e.target.value }))}
                 
                />
              </Field>
            </div>
            <div>
              <Field label="Real Name">
                <Input
                  type="text"
                  value={editingServer.real_name ?? ''}
                  onChange={(e) => setEditingServer((p) => ({ ...p, real_name: e.target.value }))}
                 
                />
              </Field>
            </div>
          </div>

          <div className="flex flex-wrap gap-4 pt-1">
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingServer.use_tls !== false}
                onChange={(e) => setEditingServer((p) => ({ ...p, use_tls: e.target.checked }))}
                className="h-4 w-4 rounded accent-accent"
              />
              Use TLS
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingServer.enabled !== false}
                onChange={(e) => setEditingServer((p) => ({ ...p, enabled: e.target.checked }))}
                className="h-4 w-4 rounded accent-accent"
              />
              Enable Bot
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingServer.auto_reconnect !== false}
                onChange={(e) =>
                  setEditingServer((p) => ({ ...p, auto_reconnect: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Auto-reconnect
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <Field label="Server password">
                <Input mono
                  type="password"
                  value={editingServer.server_password ?? ''}
                  onChange={(e) =>
                    setEditingServer((p) => ({ ...p, server_password: e.target.value }))
                  }
                  placeholder={editingServer.id ? '******** (unchanged)' : 'Optional'}
                 
                />
              </Field>
            </div>
            <div>
              <Field label="Reconnect delay (seconds)">
                <Input mono
                  type="number"
                  min={1}
                  value={editingServer.reconnect_delay ?? 30}
                  onChange={(e) =>
                    setEditingServer((p) => ({ ...p, reconnect_delay: Number(e.target.value) }))
                  }
                 
                />
              </Field>
            </div>
            <div>
              <Field label="NickServ password">
                <Input mono
                  type="password"
                  value={editingServer.nickserv_password ?? ''}
                  onChange={(e) =>
                    setEditingServer((p) => ({ ...p, nickserv_password: e.target.value }))
                  }
                  placeholder={editingServer.id ? '******** (unchanged)' : 'Optional'}
                 
                />
              </Field>
            </div>
            <label className="flex items-center gap-2 self-end text-xs text-text">
              <input
                type="checkbox"
                checked={editingServer.nickserv_identify === true}
                onChange={(e) =>
                  setEditingServer((p) => ({ ...p, nickserv_identify: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Identify to NickServ on connect
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingServer.sasl_enabled === true}
                onChange={(e) =>
                  setEditingServer((p) => ({ ...p, sasl_enabled: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              SASL authentication
            </label>
            {editingServer.sasl_enabled && (
              <>
                <div>
                  <Field label="SASL username">
                    <Input mono
                      type="text"
                      value={editingServer.sasl_username ?? ''}
                      onChange={(e) =>
                        setEditingServer((p) => ({ ...p, sasl_username: e.target.value }))
                      }
                     
                    />
                  </Field>
                </div>
                <div>
                  <Field label="SASL password">
                    <Input mono
                      type="password"
                      value={editingServer.sasl_password ?? ''}
                      onChange={(e) =>
                        setEditingServer((p) => ({ ...p, sasl_password: e.target.value }))
                      }
                      placeholder={editingServer.id ? '******** (unchanged)' : 'Optional'}
                     
                    />
                  </Field>
                </div>
              </>
            )}
          </div>

          {/* The result of "Test connection". */}
          {editingServer.id && ircTestOmitsStoredSecret(editingServer) ? (
            <p className="text-[11px] text-text-faint">
              A test uses only what is typed here. A stored password that still shows as ******** is
              not sent — retype it to test with it.
            </p>
          ) : null}
          {serverTest ? (
            <div
              role={serverTest.success ? 'status' : 'alert'}
              className={cn(
                'flex items-start gap-2 rounded-lg border p-3 text-xs',
                serverTest.success
                  ? 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text'
                  : 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text',
              )}
            >
              {serverTest.success ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              )}
              <div className="min-w-0 break-words">
                <div className="font-semibold">
                  {serverTest.success ? 'Connection test passed' : 'Connection test failed'}
                </div>
                <div className="mt-0.5">{serverTest.message}</div>
              </div>
            </div>
          ) : null}
        </div>
      </SlideOverDrawer>

      {/* Channel editor */}
      <SlideOverDrawer
        open={channelDrawerOpen}
        onOpenChange={setChannelDrawerOpen}
        title={
          editingChannel.id ? `Edit channel ${editingChannel.channel_name}` : 'Add IRC channel'
        }
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setChannelDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={
                !editingChannel.server_id ||
                !editingChannel.channel_name?.trim() ||
                saveChannelMutation.isPending ||
                !isAdmin
              }
              title={isAdmin ? undefined : adminTitle}
              onClick={() => saveChannelMutation.mutate()}
              
            >
              {saveChannelMutation.isPending ? 'Saving…' : 'Save channel'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Server</span>
            <Select
              value={editingChannel.server_id ?? ''}
              onChange={(e) =>
                setEditingChannel((p) => ({
                  ...p,
                  server_id: e.target.value ? Number(e.target.value) : undefined,
                }))
              }
             
            >
              <option value="">Select a server…</option>
              {servers.map((srv) => (
                <option key={srv.id} value={srv.id}>
                  {srv.name}
                </option>
              ))}
            </Select>
          </label>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Channel name</span>
            <Input mono
              type="text"
              value={editingChannel.channel_name ?? ''}
              onChange={(e) =>
                setEditingChannel((p) => ({ ...p, channel_name: e.target.value }))
              }
              placeholder="#noc-alerts"
             
            />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Channel key</span>
              <Input mono
                type="password"
                value={editingChannel.channel_key ?? ''}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, channel_key: e.target.value }))
                }
                placeholder={editingChannel.id ? '******** (unchanged)' : 'Optional'}
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Admin nicks</span>
              <Input mono
                type="text"
                value={editingChannel.admin_nicks ?? ''}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, admin_nicks: e.target.value }))
                }
                placeholder="alice;bob"
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">ChanServ name</span>
              <Input mono
                type="text"
                value={editingChannel.chanserv_name ?? ''}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, chanserv_name: e.target.value }))
                }
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">
                ChanServ password
              </span>
              <Input mono
                type="password"
                value={editingChannel.chanserv_password ?? ''}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, chanserv_password: e.target.value }))
                }
                placeholder={editingChannel.id ? '******** (unchanged)' : 'Optional'}
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">
                Channel operator password
              </span>
              <Input mono
                type="password"
                value={editingChannel.chan_oper_pass ?? ''}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, chan_oper_pass: e.target.value }))
                }
                placeholder={editingChannel.id ? '******** (unchanged)' : 'Optional'}
               
              />
            </label>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingChannel.auto_join !== false}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, auto_join: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Auto-join
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingChannel.send_alerts === true}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, send_alerts: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Send alerts
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingChannel.send_status === true}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, send_status: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Send status digest
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingChannel.enabled !== false}
                onChange={(e) =>
                  setEditingChannel((p) => ({ ...p, enabled: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Enabled
            </label>
          </div>
          {editingChannel.send_status && (
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">
                Status interval (minutes)
              </span>
              <Input mono
                type="number"
                min={1}
                max={1440}
                value={statusIntervalMinutes(editingChannel.status_interval)}
                onChange={(e) =>
                  setEditingChannel((p) => ({
                    ...p,
                    status_interval: statusIntervalSeconds(e.target.value),
                  }))
                }
               
              />
            </label>
          )}
        </div>
      </SlideOverDrawer>

      {/* Command editor */}
      <SlideOverDrawer
        open={commandDrawerOpen}
        onOpenChange={setCommandDrawerOpen}
        title={editingCommand.id ? `Edit command ${editingCommand.command}` : 'Add IRC command'}
        size="md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setCommandDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={!canOperate || !editingCommand.command?.trim() || saveCommandMutation.isPending}
              title={canOperate ? undefined : operatorTitle}
              onClick={() => saveCommandMutation.mutate()}
              
            >
              {saveCommandMutation.isPending ? 'Saving…' : 'Save command'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Trigger</span>
              <Input mono
                type="text"
                value={editingCommand.command ?? ''}
                onChange={(e) =>
                  setEditingCommand((p) => ({ ...p, command: e.target.value }))
                }
                placeholder="!status"
               
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-xs font-medium text-text-dim">Type</span>
              <Select
                value={editingCommand.command_type ?? 'static'}
                onChange={(e) =>
                  setEditingCommand((p) => ({ ...p, command_type: e.target.value }))
                }
               
              >
                <option value="static">Static response</option>
                <option value="status">Status</option>
                <option value="stats">Stats</option>
                <option value="custom">Custom</option>
              </Select>
            </label>
          </div>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">Description</span>
            <Input
              type="text"
              value={editingCommand.description ?? ''}
              onChange={(e) =>
                setEditingCommand((p) => ({ ...p, description: e.target.value }))
              }
             
            />
          </label>
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-text-dim">
              Response template
            </span>
            <Textarea  className="p-2.5 font-mono"
              rows={4}
              value={editingCommand.response ?? ''}
              onChange={(e) =>
                setEditingCommand((p) => ({ ...p, response: e.target.value }))
              }
              
            />
          </label>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingCommand.enabled !== false}
                onChange={(e) =>
                  setEditingCommand((p) => ({ ...p, enabled: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Enabled
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={editingCommand.admin_only === true}
                onChange={(e) =>
                  setEditingCommand((p) => ({ ...p, admin_only: e.target.checked }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Admin-only
            </label>
          </div>
        </div>
      </SlideOverDrawer>

      <ConfirmDialog
        open={!!channelToDelete}
        onOpenChange={(open) => {
          if (!open) setChannelToDelete(null);
        }}
        title={`Delete channel ${channelToDelete?.channel_name ?? ''}?`}
        description="The bot parts the channel and stops routing alerts there."
        confirmLabel="Delete channel"
        destructive
        pending={deleteChannelMutation.isPending}
        onConfirm={() => channelToDelete && deleteChannelMutation.mutate(channelToDelete.id)}
      />

      <ConfirmDialog
        open={!!commandToDelete}
        onOpenChange={(open) => {
          if (!open) setCommandToDelete(null);
        }}
        title={`Delete command ${commandToDelete?.command ?? ''}?`}
        description="The bot stops answering this trigger."
        confirmLabel="Delete command"
        destructive
        pending={deleteCommandMutation.isPending}
        onConfirm={() => commandToDelete && deleteCommandMutation.mutate(commandToDelete.id)}
      />

      <ConfirmDialog
        open={!!serverToDelete}
        onOpenChange={(open) => {
          if (!open) setServerToDelete(null);
        }}
        title={`Delete IRC server ${serverToDelete?.name ?? ''}?`}
        description="The bot disconnects immediately and its channels stop receiving notifications."
        confirmLabel="Delete server"
        destructive
        pending={deleteServerMutation.isPending}
        onConfirm={() => serverToDelete && deleteServerMutation.mutate(serverToDelete.id)}
      />
    </div>
  );
}
