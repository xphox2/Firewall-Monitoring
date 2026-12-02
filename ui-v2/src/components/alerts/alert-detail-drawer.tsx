import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { BellOff, Check, Clock, Sparkles } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatCompactNumber, formatDateTime, formatRelativeTime } from '@/lib/utils';
import {
  alertIncidentId,
  alertState,
  type AlertRow,
  type LinkedDetection,
} from '@/lib/alerts';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ParsedSyslogFields } from '@/components/alerts/parsed-syslog-fields';
import { isSyslogAlertType } from '@/lib/syslog-parse';
import { useToast } from '@/components/ui/toast';
import { Field } from '@/components/ui/field';
import { Textarea } from '@/components/ui/input';

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

const STATE_STYLE: Record<string, string> = {
  open: 'bg-sig-crit/15 text-sig-crit-text',
  acknowledged: 'bg-sig-ok/15 text-sig-ok-text',
  snoozed: 'bg-accent/15 text-accent-text',
  resolved: 'bg-bg-panel text-text-faint',
};

export interface AlertDetailDrawerProps {
  /** The alert being shown. Null while the deep link is still loading. */
  alert: AlertRow | null;
  /** The alert id the drawer was opened for. */
  alertId: number | null;
  /** True while the alert is being fetched (a deep link). */
  loading?: boolean;
  /** The flow detections behind the alert. */
  detections?: LinkedDetection[];
  /** Close the drawer (and drop the `?alert=` parameter). */
  onClose: () => void;
  /** Open the incident the alert is grouped under. */
  onOpenIncident?: (incidentId: number) => void;
}

/**
 * The alert detail drawer.
 *
 * It lives at the workspace level (not inside the list) so a deep link can
 * open it on ANY tab: the alert behind a notification link is often already
 * acknowledged, and the operator must still see what it was.
 */
export function AlertDetailDrawer({
  alert,
  alertId,
  loading = false,
  detections = [],
  onClose,
  onOpenIncident,
}: AlertDetailDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [notesDraft, setNotesDraft] = useState('');
  const [snoozeHours, setSnoozeHours] = useState('1');
  const [suggestedRule, setSuggestedRule] = useState<any>(null);

  // The drawer starts from the notes the alert already carries and only
  // changes them when the operator edits them.
  useEffect(() => {
    setNotesDraft(alert?.notes ?? '');
    setSnoozeHours('1');
    setSuggestedRule(null);
  }, [alert?.id]);

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['alerts-list'] });
    queryClient.invalidateQueries({ queryKey: ['alert-stats'] });
    queryClient.invalidateQueries({ queryKey: ['alert-detail'] });
    // The incident views count the alerts they group: an acknowledged alert
    // is still one of the incident's members, but the incident's own status
    // (open/resolved) and its alert count can change with it. The keys are
    // the ones the incident drawer and the storm-incident list use.
    queryClient.invalidateQueries({ queryKey: ['incident-alerts'] });
    queryClient.invalidateQueries({ queryKey: ['storm-incidents'] });
  };

  const ackOne = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/alerts/${id}/acknowledge`, {
        method: 'POST',
        // What is in the notes box goes with the acknowledge. An empty box
        // does not clear stored notes (the server keeps them when the
        // acknowledge carries none); "Save notes" is how notes are cleared.
        body: { notes: notesDraft },
      }),
    onSuccess: () => {
      toast({ title: 'Alert acknowledged', variant: 'success' });
      onClose();
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Acknowledge failed', description: err.message, variant: 'error' }),
  });

  const snoozeOne = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/alerts/${id}/snooze`, {
        method: 'POST',
        body: { hours: Math.max(1, Number(snoozeHours) || 1) },
      }),
    onSuccess: () => {
      toast({ title: 'Alert snoozed', variant: 'info' });
      onClose();
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Snooze failed', description: err.message, variant: 'error' }),
  });

  const unsnooze = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/alerts/${id}/unsnooze`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'Snooze cleared', variant: 'info' });
      onClose();
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Unsnooze failed', description: err.message, variant: 'error' }),
  });

  const saveNotes = useMutation({
    mutationFn: async () => {
      if (!alert) return;
      return apiFetch(`/admin/api/alerts/${alert.id}/notes`, {
        method: 'POST',
        body: { notes: notesDraft },
      });
    },
    onSuccess: () => {
      toast({ title: 'Operator notes saved', variant: 'success' });
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Save notes failed', description: err.message, variant: 'error' }),
  });

  const loadSuggestedRule = async (id: number) => {
    try {
      const res = await apiFetch<any>(`/admin/api/alerts/${id}/suggested-rule`);
      setSuggestedRule(res);
    } catch (err) {
      toast({
        title: 'Suggested rule unavailable',
        description: err instanceof Error ? err.message : 'Unable to build rule suggestion',
        variant: 'error',
      });
    }
  };

  const createSuggestedRule = useMutation({
    mutationFn: async () => {
      const rule = suggestedRule?.rule;
      if (!rule) throw new Error('No suggested rule to create');
      const { suggested_name: suggestedName, expires_hours: expiresHours, profile_name, ...rest } =
        rule;
      void profile_name;
      const expiresAt =
        typeof expiresHours === 'number' && expiresHours > 0
          ? new Date(Date.now() + expiresHours * 3600_000).toISOString()
          : undefined;
      return apiFetch('/admin/api/event-rules', {
        method: 'POST',
        body: {
          ...rest,
          name: suggestedName || 'Suppress similar alerts',
          enabled: true,
          ...(expiresAt ? { expires_at: expiresAt } : {}),
        },
      });
    },
    onSuccess: () => {
      toast({ title: 'Suppression rule created', variant: 'success' });
      setSuggestedRule(null);
      if (alert) {
        void apiFetch(`/admin/api/alerts/${alert.id}/acknowledge`, {
          method: 'POST',
          body: { notes: 'Suppressed via Event Rule' },
        }).catch(() => {});
      }
      invalidate();
    },
    onError: (err: Error) =>
      toast({ title: 'Rule creation failed', description: err.message, variant: 'error' }),
  });

  const incidentId = alert ? alertIncidentId(alert) : null;

  return (
    <SlideOverDrawer
      open={alertId !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={
        alert
          ? `${alert.alert_type} — ${alert.severity}`
          : loading
            ? 'Loading alert…'
            : 'Alert detail'
      }
      subtitle={alert ? formatRelativeTime(alert.timestamp || alert.created_at) : undefined}
      size="lg"
    >
      {!alert ? (
        <p className="text-[11px] text-text-dim">
          {loading ? 'Loading alert…' : 'This alert could not be loaded.'}
        </p>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={cn(
                'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                STATE_STYLE[alertState(alert)],
              )}
            >
              {alertState(alert)}
            </span>
            {incidentId !== null && (
              <button
                type="button"
                onClick={() => onOpenIncident?.(incidentId)}
                aria-label={`Open incident ${incidentId}`}
                title="Grouped under this incident — the individual notifications are muted."
                className="rounded bg-sig-crit/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text hover:opacity-80"
              >
                INC#{incidentId}
              </button>
            )}
            {alert.device_name && (
              <span className="font-mono text-[11px] text-text-dim">{alert.device_name}</span>
            )}
            {alert.snoozed_until && (
              <span className="text-[11px] text-accent">
                snoozed until {formatDateTime(alert.snoozed_until)}
              </span>
            )}
            {alert.source_addr && (
              <span className="rounded bg-sig-crit/15 px-1.5 py-0.5 font-mono text-[10px] text-sig-crit-text">
                source {alert.source_addr}
              </span>
            )}
          </div>

          {isSyslogAlertType(alert.alert_type) && <ParsedSyslogFields raw={alert.message} />}

          <p className="rounded-lg border border-border bg-bg-panel p-3 text-xs text-text">
            {alert.message}
          </p>

          {alert.metric_name && (
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Metric</div>
                <div className="font-mono text-xs text-text">{alert.metric_name || '—'}</div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Threshold</div>
                <div className="font-mono text-xs text-text">
                  {alert.threshold != null ? alert.threshold : '—'}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Current</div>
                <div className="font-mono text-xs text-text">
                  {alert.current_value != null ? alert.current_value : '—'}
                </div>
              </div>
            </div>
          )}

          <div>
            <h3 className="mb-1.5 text-xs font-semibold text-text">
              Linked flow detections ({detections.length})
            </h3>
            {loading ? (
              <p className="text-[11px] text-text-dim">Loading linked detections…</p>
            ) : detections.length === 0 ? (
              <p className="text-[11px] text-text-faint">No linked flow detections.</p>
            ) : (
              <div className="space-y-1.5">
                {detections.map((detection) => (
                  <div
                    key={detection.id}
                    className="rounded-lg border border-border bg-bg-panel px-2.5 py-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={cn(
                            'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                            SEVERITY_STYLE[detection.severity ?? 'info'] ?? SEVERITY_STYLE['info'],
                          )}
                        >
                          {detection.severity || 'info'}
                        </span>
                        <span className="font-mono text-[11px] text-text">
                          {detection.detector || 'detector'}
                        </span>
                        {detection.category && (
                          <span className="text-[10px] text-text-faint">{detection.category}</span>
                        )}
                      </div>
                      <span className="font-mono text-[10px] text-text-faint">
                        {formatRelativeTime(detection.detected_at)}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-text-dim">
                      {detection.src_addr || '—'} → {detection.dst_addr || '—'}
                      {detection.dst_port ? `:${detection.dst_port}` : ''}
                    </div>
                    {detection.message && (
                      <div className="text-[11px] text-text-dim">{detection.message}</div>
                    )}
                    {detection.score != null && (
                      <div className="font-mono text-[10px] text-text-faint">
                        score {formatCompactNumber(detection.score)}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <Field label="Operator notes">
              <Textarea
                className="p-2.5"
                rows={3}
                maxLength={4000}
                value={notesDraft}
                onChange={(e) => setNotesDraft(e.target.value)}
              />
            </Field>
            <button
              type="button"
              onClick={() => saveNotes.mutate()}
              disabled={saveNotes.isPending}
              className="mt-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text disabled:opacity-50"
            >
              Save notes
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
            {!alert.acknowledged && !alert.resolved_at && (
              <button
                type="button"
                onClick={() => ackOne.mutate(alert.id)}
                disabled={ackOne.isPending}
                className="inline-flex items-center gap-1.5 rounded-md bg-sig-ok px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
              >
                <Check className="h-3.5 w-3.5" /> Acknowledge
              </button>
            )}
            <div className="flex items-center gap-1.5">
              <input
                type="number"
                min={1}
                value={snoozeHours}
                onChange={(e) => setSnoozeHours(e.target.value)}
                aria-label="Snooze hours"
                className="w-16 rounded border border-border bg-bg-panel px-2 py-1.5 font-mono text-xs text-text"
              />
              <button
                type="button"
                onClick={() => snoozeOne.mutate(alert.id)}
                disabled={snoozeOne.isPending}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text disabled:opacity-50"
              >
                <Clock className="h-3.5 w-3.5" /> Snooze hours
              </button>
            </div>
            {alert.snoozed_until && (
              <button
                type="button"
                onClick={() => unsnooze.mutate(alert.id)}
                disabled={unsnooze.isPending}
                className="inline-flex items-center gap-1.5 rounded-md border border-sig-warn/40 bg-sig-warn/10 px-3 py-1.5 text-xs font-medium text-sig-warn-text disabled:opacity-50"
              >
                <BellOff className="h-3.5 w-3.5" /> Unsnooze
              </button>
            )}
          </div>

          <div className="rounded-lg border border-border bg-bg-card p-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold text-text">Suggest a suppression rule</div>
                <div className="text-[11px] text-text-dim">
                  Pre-fill a rule for this alert&apos;s source and type.
                </div>
              </div>
              <button
                type="button"
                onClick={() => loadSuggestedRule(alert.id)}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-[11px] font-medium text-text"
              >
                <Sparkles className="h-3 w-3 text-accent" /> Suggest
              </button>
            </div>
            {suggestedRule && (
              <div className="mt-2 space-y-2">
                <pre className="max-h-48 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
                  {JSON.stringify(suggestedRule?.rule ?? suggestedRule, null, 2)}
                </pre>
                <button
                  type="button"
                  disabled={!suggestedRule?.rule || createSuggestedRule.isPending}
                  onClick={() => createSuggestedRule.mutate()}
                  className="w-full rounded bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent disabled:opacity-50"
                >
                  Create rule and acknowledge
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </SlideOverDrawer>
  );
}
