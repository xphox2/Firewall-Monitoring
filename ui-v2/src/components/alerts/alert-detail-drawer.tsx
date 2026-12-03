import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BellOff, Check, Clock, SlidersHorizontal, VolumeX } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatCompactNumber, formatDateTime, formatRelativeTime } from '@/lib/utils';
import {
  ALERT_STATE_LABEL,
  alertDeviceLabel,
  alertIncidentId,
  alertState,
  parseSnoozeHours,
  type AlertRow,
  type LinkedDetection,
} from '@/lib/alerts';
import {
  buildCustomizePrefill,
  buildSuppressPrefill,
  buildSuppressSourcePrefill,
  isDigestAlertType,
  isSuppressibleAlertType,
  storeRulePrefill,
  type RulePrefill,
  type SuggestedRuleResult,
} from '@/lib/rule-prefill';
import { detectionFlowsLink } from '@/lib/detection-samples';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ParsedSyslogFields } from '@/components/alerts/parsed-syslog-fields';
import { DetectionSamples } from '@/components/alerts/detection-samples';
import { IpRef } from '@/components/ui/ip-ref';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import { useAlertRoles } from '@/components/alerts/use-alert-roles';
import { isSyslogAlertType } from '@/lib/syslog-parse';
import { useToast } from '@/components/ui/toast';
import { Field } from '@/components/ui/field';
import { Input, Textarea } from '@/components/ui/input';
import { retiredSuffix } from '@/lib/device-label';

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
  suppressed: 'bg-bg-panel text-text-dim',
};

/** Where the Event Rules editor lives. */
const EVENT_RULES_PATH = '/configuration/alerting?tab=event-rules';

type RuleMode = 'suppress' | 'customize';

/** A stable empty list, so the address memo below does not rerun every render. */
const NO_DETECTIONS: LinkedDetection[] = [];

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
  detections = NO_DETECTIONS,
  onClose,
  onOpenIncident,
}: AlertDetailDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { canOperate, isAdmin, operatorTitle, adminTitle } = useAlertRoles();

  const [notesDraft, setNotesDraft] = useState('');
  const [snoozeHours, setSnoozeHours] = useState('4');
  const [snoozeReason, setSnoozeReason] = useState('');
  // Why a rule cannot be built from this alert, as the server explained it.
  const [ruleRefusal, setRuleRefusal] = useState<{ reason: string; alternative?: string } | null>(
    null,
  );
  // The detections whose sampled packets are open.
  const [openSamples, setOpenSamples] = useState<Set<number>>(new Set());
  // A detection row stores bare addresses; the country flag and ASN come from
  // the shared GeoIP lookup, as the classic console enriched the same rows.
  const detectionAddresses = useMemo(
    () => detections.flatMap((detection) => [detection.src_addr, detection.dst_addr]),
    [detections],
  );
  const detectionGeo = useGeoLookup(detectionAddresses);

  // The drawer starts from the notes the alert already carries and only
  // changes them when the operator edits them.
  useEffect(() => {
    setNotesDraft(alert?.notes ?? '');
    setSnoozeHours('4');
    setSnoozeReason('');
    setRuleRefusal(null);
    setOpenSamples(new Set());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alert?.id]);

  // The device list says whether the alert's device has been retired.
  const { data: devices } = useQuery({
    queryKey: ['devices'],
    queryFn: () =>
      apiFetch<Array<{ id: number; name: string; retired_at?: string | null }> | null>(
        '/admin/api/devices',
      ),
    staleTime: 300_000,
    enabled: alertId !== null,
  });

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['alerts-list'] });
    queryClient.invalidateQueries({ queryKey: ['alert-stats'] });
    queryClient.invalidateQueries({ queryKey: ['alert-stats-type'] });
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

  const parsedSnoozeHours = parseSnoozeHours(snoozeHours);

  const snoozeOne = useMutation({
    mutationFn: async (id: number) => {
      if (parsedSnoozeHours === null) throw new Error('Enter 1 to 720 hours');
      return apiFetch<{ snoozed_until?: string }>(`/admin/api/alerts/${id}/snooze`, {
        method: 'POST',
        // The reason is stored with the snooze (who, until when, why).
        body: { hours: parsedSnoozeHours, reason: snoozeReason.trim() },
      });
    },
    onSuccess: (res) => {
      toast({
        title: res?.snoozed_until
          ? `Alert snoozed until ${formatDateTime(res.snoozed_until)}`
          : 'Alert snoozed',
        variant: 'info',
      });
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

  /*
   * Hand a rule to the Event Rules editor.
   *
   * The editor is the review step: the operator sees the matcher, the scope
   * and the layer the rule lands in before anything is saved. The rule
   * travels in sessionStorage (one-shot), the way the legacy console passed
   * it, and the editor opens pre-filled.
   */
  const handOff = (prefill: RulePrefill) => {
    if (!storeRulePrefill(prefill)) {
      toast({
        title: 'Could not open the rule editor',
        description:
          'The browser refused to store the suggested rule. Create the rule under Alerting → Event Rules.',
        variant: 'error',
      });
      return;
    }
    navigate(EVENT_RULES_PATH);
  };

  const ruleFromAlert = useMutation({
    mutationFn: async (vars: { id: number; mode: RuleMode }) => {
      const suggestion = await apiFetch<SuggestedRuleResult | null>(
        `/admin/api/alerts/${vars.id}/suggested-rule`,
      );
      return { suggestion, ...vars };
    },
    onSuccess: ({ suggestion, id, mode }) => {
      if (!suggestion) {
        toast({ title: 'Could not build a rule from this alert', variant: 'error' });
        return;
      }
      if (!suggestion.supported) {
        setRuleRefusal({
          reason: suggestion.reason || 'Event rules do not apply to this alert type.',
          alternative: suggestion.alternative,
        });
        return;
      }
      setRuleRefusal(null);
      handOff(
        mode === 'customize'
          ? buildCustomizePrefill(id, suggestion)
          : buildSuppressPrefill(id, suggestion),
      );
    },
    onError: (err: Error) =>
      toast({ title: 'Failed to build the rule', description: err.message, variant: 'error' }),
  });

  const incidentId = alert ? alertIncidentId(alert) : null;
  const state = alert ? alertState(alert) : 'open';
  const device = alert ? alertDeviceLabel(alert) : null;
  const deviceRetiredAt =
    device?.deviceId != null
      ? ((devices ?? []).find((d) => d.id === device.deviceId)?.retired_at ?? null)
      : null;
  const suppressible = isSuppressibleAlertType(alert?.alert_type);
  const isDigest = isDigestAlertType(alert?.alert_type);
  const isOpen = state === 'open' || state === 'snoozed';
  // The legacy console showed the block when ANY of the three is set: a
  // threshold with no metric name is still worth reading.
  const hasMetric = Boolean(alert && (alert.metric_name || alert.threshold || alert.current_value));

  const toggleSamples = (id: number) =>
    setOpenSamples((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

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
      subtitle={
        alert
          ? `${formatDateTime(alert.timestamp || alert.created_at)} · ${formatRelativeTime(
              alert.timestamp || alert.created_at,
            )}`
          : undefined
      }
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
                STATE_STYLE[state],
              )}
            >
              {state === 'suppressed'
                ? 'Suppressed (maintenance)'
                : state === 'resolved'
                  ? 'Resolved (auto-cleared)'
                  : ALERT_STATE_LABEL[state]}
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
            {alert.source_addr && (
              <span className="rounded bg-sig-crit/15 px-1.5 py-0.5 font-mono text-[10px] text-sig-crit-text">
                source {alert.source_addr}
              </span>
            )}
          </div>

          {/* When it changed state, who did it and why. */}
          {state === 'snoozed' && (
            <p className="text-[11px] text-text-dim">
              Snoozed until{' '}
              <span className="font-mono text-text">{formatDateTime(alert.snoozed_until)}</span>
              {alert.snoozed_by ? <> · by {alert.snoozed_by}</> : null}
              {alert.snoozed_reason ? <> · reason: {alert.snoozed_reason}</> : null}
            </p>
          )}
          {state === 'resolved' && (
            <p className="text-[11px] text-text-dim">
              Resolved at{' '}
              <span className="font-mono text-text">{formatDateTime(alert.resolved_at)}</span>
              {alert.notes ? <> · {alert.notes}</> : null}
            </p>
          )}
          {state === 'acknowledged' && alert.acknowledged_at && (
            <p className="text-[11px] text-text-dim">
              Acknowledged at{' '}
              <span className="font-mono text-text">{formatDateTime(alert.acknowledged_at)}</span>
            </p>
          )}
          {state === 'suppressed' && (
            <p className="text-[11px] text-text-dim">
              Raised during a maintenance window: no notification was sent.
            </p>
          )}

          <dl className="grid grid-cols-2 gap-2">
            <div className="rounded-lg border border-border bg-bg-panel p-2.5">
              <dt className="text-[10px] uppercase text-text-faint">Time</dt>
              <dd className="font-mono text-xs text-text">
                {formatDateTime(alert.timestamp || alert.created_at)}
              </dd>
            </div>
            <div className="rounded-lg border border-border bg-bg-panel p-2.5">
              <dt className="text-[10px] uppercase text-text-faint">Device</dt>
              <dd className="font-mono text-xs text-text" title={device?.title}>
                {device?.deviceId != null ? (
                  <Link
                    to={`/devices/${device.deviceId}`}
                    className="text-accent-text underline"
                  >
                    {device.text}
                  </Link>
                ) : (
                  (device?.text ?? '—')
                )}
                {deviceRetiredAt ? (
                  <span className="ml-1 text-text-faint">{retiredSuffix(deviceRetiredAt).trim()}</span>
                ) : null}
              </dd>
            </div>
            <div className="rounded-lg border border-border bg-bg-panel p-2.5">
              <dt className="text-[10px] uppercase text-text-faint">Site</dt>
              <dd className="font-mono text-xs text-text">{alert.site_name || '—'}</dd>
            </div>
            <div className="rounded-lg border border-border bg-bg-panel p-2.5">
              <dt className="text-[10px] uppercase text-text-faint">Notification profile</dt>
              <dd className="font-mono text-xs text-text">
                {alert.policy_id ? `ID ${alert.policy_id}` : 'N/A'}
              </dd>
            </div>
          </dl>

          {device?.deviceId != null && (
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-text-dim">
              <span>Drill into:</span>
              <Link
                to={`/alerts?device_id=${device.deviceId}`}
                title="Show all alerts from this device"
                className="text-accent-text underline"
              >
                All alerts
              </Link>
              <Link
                to={`/syslog?device_id=${device.deviceId}`}
                title="Show syslog entries from this device"
                className="text-accent-text underline"
              >
                Related syslog
              </Link>
            </div>
          )}

          {isSyslogAlertType(alert.alert_type) && <ParsedSyslogFields raw={alert.message} />}

          <p className="whitespace-pre-wrap break-words rounded-lg border border-border bg-bg-panel p-3 text-xs text-text">
            {alert.message}
          </p>

          {hasMetric && (
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Metric</div>
                <div className="break-all font-mono text-xs text-text">
                  {alert.metric_name || '—'}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Threshold</div>
                <div className="font-mono text-xs text-text">
                  {alert.threshold ? alert.threshold : '—'}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel p-2.5">
                <div className="text-[10px] uppercase text-text-faint">Current</div>
                <div className="font-mono text-xs text-text">
                  {alert.current_value ? alert.current_value : '—'}
                </div>
              </div>
            </div>
          )}

          <div>
            <h3 className="mb-1.5 text-xs font-semibold text-text">
              {isDigest
                ? `Offenders in this storm (${detections.length} flagged)`
                : `Flows & detectors behind this alert (${detections.length})`}
            </h3>
            {loading ? (
              <p className="text-[11px] text-text-dim">Loading linked detections…</p>
            ) : detections.length === 0 ? (
              <p className="text-[11px] text-text-faint">No linked flow detections.</p>
            ) : (
              <div className="space-y-1.5">
                {detections.map((detection) => {
                  const src = detection.src_addr?.trim() ?? '';
                  const samplesOpen = openSamples.has(detection.id);
                  const samplesId = `alert-detection-samples-${detection.id}`;
                  return (
                    <div
                      key={detection.id}
                      className="rounded-lg border border-border bg-bg-panel px-2.5 py-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={cn(
                              'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                              SEVERITY_STYLE[detection.severity ?? 'info'] ??
                                SEVERITY_STYLE['info'],
                            )}
                          >
                            {detection.severity || 'info'}
                          </span>
                          <span className="font-mono text-[11px] text-text">
                            {detection.detector || 'detector'}
                          </span>
                          {detection.category && (
                            <span className="text-[10px] text-text-faint">
                              {detection.category}
                            </span>
                          )}
                        </div>
                        <span
                          className="font-mono text-[10px] text-text-faint"
                          title={formatRelativeTime(detection.detected_at)}
                        >
                          {formatDateTime(detection.detected_at)}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-1.5 font-mono text-[11px] text-text-dim">
                        {src ? (
                          <IpRef ip={src} geo={lookupGeoEntry(detectionGeo, src)} />
                        ) : (
                          <span>?</span>
                        )}
                        <span aria-hidden="true">→</span>
                        <span className="sr-only">to</span>
                        {detection.dst_addr ? (
                          <IpRef
                            ip={detection.dst_addr}
                            port={detection.dst_port}
                            geo={lookupGeoEntry(detectionGeo, detection.dst_addr)}
                          />
                        ) : (
                          <span>many</span>
                        )}
                      </div>
                      {detection.message && (
                        <div className="text-[11px] text-text-dim">{detection.message}</div>
                      )}
                      {detection.score != null && (
                        <div className="font-mono text-[10px] text-text-faint">
                          score {formatCompactNumber(detection.score)}
                        </div>
                      )}
                      {src && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => toggleSamples(detection.id)}
                            aria-expanded={samplesOpen}
                            aria-controls={samplesId}
                            className="rounded border border-border bg-bg-card px-2 py-0.5 text-[10px] font-medium text-text hover:bg-bg-hover"
                          >
                            {samplesOpen ? 'Hide sampled packets' : 'Show sampled packets'}
                          </button>
                          <Link
                            to={detectionFlowsLink({
                              srcAddr: src,
                              dstAddr: detection.dst_addr,
                              dstPort: detection.dst_port,
                            })}
                            className="text-[10px] text-accent-text underline"
                          >
                            Open in Flows
                          </Link>
                          <Link
                            to={`/threat-intel?tab=lookup&q=${encodeURIComponent(src)}`}
                            title="Look this source up in Threat Intelligence"
                            className="text-[10px] text-accent-text underline"
                          >
                            Threat intel
                          </Link>
                          {suppressible && !alert.resolved_at && (
                            <button
                              type="button"
                              disabled={!isAdmin}
                              title={
                                adminTitle ??
                                'Open the Event Rules editor with a temporary (24 h) rule suppressing this source'
                              }
                              onClick={() =>
                                handOff(buildSuppressSourcePrefill(alert.id, src, isDigest))
                              }
                              className="inline-flex items-center gap-1 rounded border border-border bg-bg-card px-2 py-0.5 text-[10px] font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              <VolumeX className="h-3 w-3" aria-hidden="true" />
                              Suppress source
                              <span className="sr-only"> {src}</span>
                            </button>
                          )}
                        </div>
                      )}
                      {src && samplesOpen && (
                        <div id={samplesId} className="mt-1.5">
                          <DetectionSamples
                            srcAddr={src}
                            dstAddr={detection.dst_addr}
                            dstPort={detection.dst_port}
                          />
                        </div>
                      )}
                    </div>
                  );
                })}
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
                disabled={!canOperate}
                title={operatorTitle}
              />
            </Field>
            <button
              type="button"
              onClick={() => saveNotes.mutate()}
              disabled={saveNotes.isPending || !canOperate}
              title={operatorTitle}
              className="mt-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text disabled:cursor-not-allowed disabled:opacity-50"
            >
              Save notes
            </button>
          </div>

          {state !== 'suppressed' && (
            <div className="space-y-2 border-t border-border pt-3">
              <div className="flex flex-wrap items-center gap-2">
                {!alert.acknowledged && !alert.resolved_at && (
                  <button
                    type="button"
                    onClick={() => ackOne.mutate(alert.id)}
                    disabled={ackOne.isPending || !canOperate}
                    title={operatorTitle}
                    className="inline-flex items-center gap-1.5 rounded-md bg-sig-ok px-3 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Check className="h-3.5 w-3.5" /> Acknowledge
                  </button>
                )}
                {state === 'snoozed' && (
                  <button
                    type="button"
                    onClick={() => unsnooze.mutate(alert.id)}
                    disabled={unsnooze.isPending || !canOperate}
                    title={operatorTitle}
                    className="inline-flex items-center gap-1.5 rounded-md border border-sig-warn/40 bg-sig-warn/10 px-3 py-1.5 text-xs font-medium text-sig-warn-text disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <BellOff className="h-3.5 w-3.5" /> Unsnooze
                  </button>
                )}
              </div>
              {isOpen && (
                <div className="flex flex-wrap items-end gap-2">
                  <label className="block">
                    <span className="mb-1 block text-[10px] uppercase text-text-faint">
                      Snooze hours (1–720)
                    </span>
                    <Input
                      mono
                      type="number"
                      min={1}
                      max={720}
                      value={snoozeHours}
                      onChange={(e) => setSnoozeHours(e.target.value)}
                      aria-invalid={parsedSnoozeHours === null}
                      disabled={!canOperate}
                      className="w-20"
                    />
                  </label>
                  <label className="block min-w-[160px] flex-1">
                    <span className="mb-1 block text-[10px] uppercase text-text-faint">
                      Reason (optional, kept with the snooze)
                    </span>
                    <Input
                      type="text"
                      maxLength={500}
                      value={snoozeReason}
                      onChange={(e) => setSnoozeReason(e.target.value)}
                      disabled={!canOperate}
                    />
                  </label>
                  <button
                    type="button"
                    onClick={() => snoozeOne.mutate(alert.id)}
                    disabled={snoozeOne.isPending || !canOperate || parsedSnoozeHours === null}
                    title={
                      operatorTitle ??
                      (parsedSnoozeHours === null ? 'Enter 1 to 720 hours' : undefined)
                    }
                    className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Clock className="h-3.5 w-3.5" /> Snooze
                  </button>
                </div>
              )}
            </div>
          )}

          <div className="rounded-lg border border-border bg-bg-card p-3">
            <div className="text-xs font-semibold text-text">Event rule from this alert</div>
            <p className="mt-0.5 text-[11px] text-text-dim">
              Opens the Event Rules editor pre-filled for review. Nothing is saved until you save
              the rule there.
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!isAdmin || ruleFromAlert.isPending}
                title={adminTitle ?? 'Stop alerts like this one with a suppress rule'}
                onClick={() => ruleFromAlert.mutate({ id: alert.id, mode: 'suppress' })}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-[11px] font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <VolumeX className="h-3 w-3 text-accent" aria-hidden="true" /> Suppress with a rule
              </button>
              <button
                type="button"
                disabled={!isAdmin || ruleFromAlert.isPending}
                title={
                  adminTitle ??
                  'Change how alerts like this one fire (opens the rule that fired it, when there is one)'
                }
                onClick={() => ruleFromAlert.mutate({ id: alert.id, mode: 'customize' })}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-[11px] font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
              >
                <SlidersHorizontal className="h-3 w-3 text-accent" aria-hidden="true" /> Customize
                with a rule
              </button>
            </div>
            {ruleRefusal && (
              <div
                role="status"
                className="mt-2 rounded border border-sig-warn/40 bg-sig-warn/10 px-2.5 py-2 text-[11px] text-sig-warn-text"
              >
                <p>{ruleRefusal.reason}</p>
                {ruleRefusal.alternative === 'silence_source' && (
                  <p className="mt-1">
                    Use “Suppress source” on a flagged source above instead.
                  </p>
                )}
                {ruleRefusal.alternative === 'maintenance' && (
                  <p className="mt-1">
                    A{' '}
                    <Link to="/maintenance" className="underline">
                      maintenance window
                    </Link>{' '}
                    silences this kind of alert for a planned period.
                  </p>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </SlideOverDrawer>
  );
}
