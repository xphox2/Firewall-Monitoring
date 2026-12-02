import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { ColumnDef } from '@tanstack/react-table';
import { Ban, DatabaseBackup, Play, RefreshCw, Trash2 } from 'lucide-react';
import { apiFetch, ApiError } from '@/lib/api';
import { cn, formatBytes, formatDateTime, formatNumber } from '@/lib/utils';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { StepUpAuthDialog, type StepUpCredentials } from '@/components/ui/step-up-auth-dialog';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { Input, Select } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';
import {
  RESTORE_DEFAULT_RATE,
  RESTORE_DEFAULT_TTL_DAYS,
  RESTORE_MAX_DAYS,
  RESTORE_MAX_RATE,
  RESTORE_MAX_TTL_DAYS,
  RESTORE_MIN_RATE,
  RESTORE_STREAMS,
  emptyRestoreDraft,
  estimateFromPayload,
  restoreActions,
  restoreDraftError,
  restoreIsActive,
  restoreJobList,
  restoreProgressPercent,
  restoreRequestBody,
  restoreStatusTone,
  type ArchiveRestoreEstimate,
  type ArchiveRestoreJob,
  type RestoreDraft,
  type RestoreTone,
} from '@/lib/archive-restore';

export interface ArchiveRestoresProps {
  /**
   * Every restore route is admin-only on the server (the reads included),
   * so the controls are disabled for anyone else.
   */
  isAdmin: boolean;
  /** Why the controls are disabled when `isAdmin` is false. */
  adminTitle: string;
  /** Whether the step-up asks for an authenticator code. */
  totpEnabled?: boolean;
}

const TONE_CLASS: Record<RestoreTone, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  accent: 'bg-accent/15 text-accent-text',
  mute: 'bg-bg-panel text-text-faint',
};

const DISABLED = 'disabled:cursor-not-allowed disabled:opacity-40';

type StepUp =
  | { kind: 'start' }
  | { kind: 'resume'; job: ArchiveRestoreJob }
  | { kind: 'drop'; job: ArchiveRestoreJob };

function streamLabel(stream: string): string {
  return RESTORE_STREAMS.find((s) => s.id === stream)?.label ?? stream;
}

function StatusBadge({ job }: { job: ArchiveRestoreJob }) {
  return (
    <span
      className={cn(
        'rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase',
        TONE_CLASS[restoreStatusTone(job.status)],
      )}
    >
      {job.status || 'unknown'}
    </span>
  );
}

function Progress({ job }: { job: ArchiveRestoreJob }) {
  const pct = restoreProgressPercent(job);
  return (
    <div className="min-w-0 font-mono text-[11px] text-text">
      <div>
        {formatNumber(job.objects_done)}/{formatNumber(job.objects_total)} objects
        {pct !== null ? ` · ${pct}%` : ''}
      </div>
      <div className="text-text-dim">
        {formatNumber(job.rows_loaded)} rows loaded
        {job.rows_estimate ? ` of ~${formatNumber(job.rows_estimate)}` : ''}
      </div>
      {typeof job.staging_bytes === 'number' && job.staging_bytes >= 0 ? (
        <div className="text-text-faint">staging {formatBytes(job.staging_bytes)}</div>
      ) : null}
    </div>
  );
}

/** What went wrong, and what the restore could not cover. */
function JobNotes({ job }: { job: ArchiveRestoreJob }) {
  if (!job.error && !job.note) return null;
  return (
    <div className="mt-1 space-y-0.5 text-[11px]">
      {job.error ? (
        <div className="break-words text-sig-crit-text">Error: {job.error}</div>
      ) : null}
      {job.note ? <div className="break-words text-sig-warn-text">Note: {job.note}</div> : null}
    </div>
  );
}

/**
 * Restores of archived raw logs to staging tables: the list, and the start,
 * cancel, resume and drop of a restore.
 *
 * A restore downloads verified archive objects and loads the requested days
 * into a staging table next to the live data (`restore_<id>_<table>`); it
 * never writes into the live tables. Starting, resuming and dropping one
 * re-authenticate; a cancel does not.
 */
export function ArchiveRestores({ isAdmin, adminTitle, totpEnabled }: ArchiveRestoresProps) {
  const toast = useToast();
  const queryClient = useQueryClient();

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['archive-restores'],
    queryFn: () => apiFetch<unknown>('/admin/api/archive/restores'),
    // A running restore moves; an idle list does not need a poll.
    refetchInterval: (query) =>
      restoreJobList(query.state.data).some((job) => restoreIsActive(job.status)) ? 5_000 : 30_000,
  });
  const jobs = useMemo(() => restoreJobList(data), [data]);

  // The devices, for the "one device" filter of a new restore.
  const [formOpen, setFormOpen] = useState(false);
  const { data: devicesList, isError: devicesError } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }> | null>('/admin/api/devices'),
    staleTime: 300_000,
    enabled: formOpen,
  });
  const devices = devicesList ?? [];
  const deviceName = (id?: number | null) =>
    id ? devices.find((d) => d.id === id)?.name ?? `device #${id}` : 'every device';

  const [draft, setDraft] = useState<RestoreDraft>(emptyRestoreDraft);
  // The estimate of the last start the server refused for disk space.
  const [estimate, setEstimate] = useState<ArchiveRestoreEstimate | null>(null);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState<StepUp | null>(null);
  const [cancelTarget, setCancelTarget] = useState<ArchiveRestoreJob | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const draftError = restoreDraftError(draft);
  const patch = (next: Partial<RestoreDraft>) => {
    setDraft((prev) => ({ ...prev, ...next }));
    // The refusal belonged to the request as it was.
    setRefusal(null);
  };

  const openForm = () => {
    setDraft(emptyRestoreDraft());
    setEstimate(null);
    setRefusal(null);
    setFormOpen(true);
  };

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['archive-restores'] });

  const startRestore = async (creds: StepUpCredentials) => {
    try {
      const job = await apiFetch<ArchiveRestoreJob>('/admin/api/archive/restores', {
        method: 'POST',
        body: restoreRequestBody(draft, creds),
      });
      toast.success(
        `Restore #${job?.id ?? ''} queued`,
        'The restore worker picks it up on its next pass.',
      );
      setFormOpen(false);
      setEstimate(null);
      setRefusal(null);
      void refresh();
    } catch (err) {
      /*
       * The request is planned BEFORE the password is checked, so a refusal
       * (nothing archived for those days, not enough disk) is about the
       * form, not about the credentials. It is shown in the form — with the
       * estimate when the server sent one — and rethrown so the dialog
       * shows it as well.
       */
      if (err instanceof ApiError && err.status !== 403 && err.status !== 401) {
        setRefusal(err.message);
        setEstimate(estimateFromPayload(err.details));
      }
      throw err;
    }
  };

  const resumeRestore = async (job: ArchiveRestoreJob, creds: StepUpCredentials) => {
    await apiFetch(`/admin/api/archive/restores/${job.id}/resume`, {
      method: 'POST',
      body: creds,
    });
    toast.success(`Restore #${job.id} resumed`, 'It continues from the objects already loaded.');
    void refresh();
  };

  const dropRestore = async (job: ArchiveRestoreJob, creds: StepUpCredentials) => {
    await apiFetch(`/admin/api/archive/restores/${job.id}`, {
      method: 'DELETE',
      body: creds,
    });
    toast.success(`Dropped restore #${job.id}`);
    void refresh();
  };

  const cancelRestore = async () => {
    if (!cancelTarget) return;
    const job = cancelTarget;
    setCancelling(true);
    try {
      const res = await apiFetch<{ id: number; status: string }>(
        `/admin/api/archive/restores/${job.id}/cancel`,
        { method: 'POST' },
      );
      toast.success(
        `Restore #${job.id} ${res?.status === 'cancelling' ? 'is stopping' : 'cancelled'}`,
        res?.status === 'cancelling'
          ? 'The worker stops after the object it is reading.'
          : undefined,
      );
    } catch (err) {
      toast.error(
        `Restore #${job.id} was not cancelled`,
        err instanceof Error ? err.message : 'The request failed.',
      );
    } finally {
      setCancelling(false);
      setCancelTarget(null);
      void refresh();
    }
  };

  const renderActions = (job: ArchiveRestoreJob) => {
    const can = restoreActions(job.status);
    if (!can.cancel && !can.resume && !can.drop) return null;
    return (
      <div className="flex flex-wrap items-center justify-end gap-1.5">
        {can.cancel ? (
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Stop this restore' : adminTitle}
            aria-label={`Cancel restore #${job.id}`}
            onClick={() => setCancelTarget(job)}
            className={cn(
              'inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text',
              DISABLED,
            )}
          >
            <Ban className="h-3 w-3" aria-hidden="true" />
            Cancel
          </button>
        ) : null}
        {can.resume ? (
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Continue this restore from where it stopped' : adminTitle}
            aria-label={`Resume restore #${job.id}`}
            onClick={() => setStepUp({ kind: 'resume', job })}
            className={cn(
              'inline-flex items-center gap-1 rounded border border-accent/40 bg-accent/10 px-2 py-1 text-[11px] text-accent-text hover:bg-accent/20',
              DISABLED,
            )}
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            Resume
          </button>
        ) : null}
        {can.drop ? (
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Delete the staged rows of this restore' : adminTitle}
            aria-label={`Drop restore #${job.id}`}
            onClick={() => setStepUp({ kind: 'drop', job })}
            className={cn(
              'inline-flex items-center gap-1 rounded border border-sig-crit/40 bg-sig-crit/10 px-2 py-1 text-[11px] text-sig-crit-text hover:bg-sig-crit/20',
              DISABLED,
            )}
          >
            <Trash2 className="h-3 w-3" aria-hidden="true" />
            Drop
          </button>
        ) : null}
      </div>
    );
  };

  const columns: ColumnDef<ArchiveRestoreJob, unknown>[] = [
    {
      accessorKey: 'id',
      header: 'ID',
      cell: ({ row }) => <span className="font-mono">#{row.original.id}</span>,
    },
    {
      accessorKey: 'stream',
      header: 'Stream',
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className="font-medium text-text">{streamLabel(row.original.stream)}</div>
          <div className="font-mono text-[11px] text-text-dim">
            {row.original.from_day} → {row.original.to_day} (UTC)
          </div>
          <div className="text-[11px] text-text-faint">
            {row.original.device_id ? `device #${row.original.device_id}` : 'every device'}
            {row.original.renormalize ? ' · re-normalize' : ''}
            {row.original.replace ? ' + replace' : ''}
            {row.original.from_bucket ? ' · from bucket' : ''}
            {row.original.force ? ' · forced' : ''}
          </div>
        </div>
      ),
    },
    {
      accessorKey: 'status',
      header: 'State',
      cell: ({ row }) => (
        <div className="min-w-0 max-w-xs">
          <StatusBadge job={row.original} />
          <JobNotes job={row.original} />
        </div>
      ),
    },
    {
      id: 'progress',
      header: 'Progress',
      cell: ({ row }) => <Progress job={row.original} />,
    },
    {
      id: 'when',
      header: 'Requested',
      meta: { hideUntil: 'lg' },
      cell: ({ row }) => (
        <div className="font-mono text-[11px] text-text-dim">
          <div>{formatDateTime(row.original.created_at)}</div>
          {row.original.requested_by ? (
            <div className="text-text-faint">by {row.original.requested_by}</div>
          ) : null}
          {row.original.status !== 'dropped' && row.original.expires_at ? (
            <div className="text-text-faint">
              staging kept until {formatDateTime(row.original.expires_at)}
            </div>
          ) : null}
        </div>
      ),
    },
    {
      // Carried into the phone card by ResponsiveDataView, so the card must
      // not render the actions a second time.
      id: 'actions',
      header: '',
      cell: ({ row }) => renderActions(row.original),
    },
  ];

  const stepUpProps = (() => {
    if (!stepUp) return null;
    if (stepUp.kind === 'start') {
      return {
        title: 'Start the restore',
        description: `${streamLabel(draft.stream)}, ${draft.from} → ${draft.to} (UTC), ${
          draft.deviceId ? deviceName(Number(draft.deviceId)) : 'every device'
        }. The rows are loaded into a staging table, not into the live tables.${
          draft.renormalize
            ? draft.replace
              ? ' Then the normalized events of those rows are REWRITTEN.'
              : ' Then normalized events are written for the rows that have none.'
            : ''
        }${draft.force ? ' The disk-space check is skipped.' : ''}`,
        confirmLabel: 'Start restore',
        danger: draft.force || (draft.renormalize && draft.replace),
        onConfirm: startRestore,
      };
    }
    if (stepUp.kind === 'resume') {
      const job = stepUp.job;
      return {
        title: `Resume restore #${job.id}`,
        description: `${streamLabel(job.stream)}, ${job.from_day} → ${job.to_day}. The restore is queued again and continues with the objects it has not loaded yet.`,
        confirmLabel: 'Resume restore',
        danger: false,
        onConfirm: (creds: StepUpCredentials) => resumeRestore(job, creds),
      };
    }
    const job = stepUp.job;
    return {
      title: `Drop staged restore #${job.id}`,
      description: `The staging table ${job.staging_table || `of restore #${job.id}`} and its ${formatNumber(job.rows_loaded)} restored rows are deleted. The archive itself is not touched. This cannot be undone.`,
      confirmLabel: 'Drop restore',
      danger: true,
      onConfirm: (creds: StepUpCredentials) => dropRestore(job, creds),
    };
  })();

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg-panel/50 px-4 py-3">
        <div>
          <h3 className="font-display text-sm font-bold text-text">
            Restores to Staging Database
          </h3>
          <p className="mt-0.5 text-xs text-text-faint">
            Download archived chunks back into staging tables for historical forensics.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void refetch()}
            disabled={isFetching}
            className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2.5 py-1 text-xs text-text-dim hover:text-text disabled:opacity-60"
          >
            <RefreshCw className={cn('h-3 w-3', isFetching && 'animate-spin')} aria-hidden="true" />
            Refresh
          </button>
          <button
            type="button"
            disabled={!isAdmin}
            title={isAdmin ? 'Restore archived days into a staging table' : adminTitle}
            onClick={openForm}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1 text-xs font-semibold text-on-accent hover:opacity-90',
              DISABLED,
            )}
          >
            <DatabaseBackup className="h-3.5 w-3.5" aria-hidden="true" />
            New restore
          </button>
        </div>
      </div>

      <ResponsiveDataView
        className="p-3"
        data={jobs}
        columns={columns}
        getRowId={(row) => String(row.id)}
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyTitle="No archive restore jobs."
        emptyDescription={'Use "New restore" to load archived days into a staging table.'}
        renderMobileCard={(job) => (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-text">{streamLabel(job.stream)}</span>
              <span className="font-mono text-[11px] text-text-dim">#{job.id}</span>
            </div>
            <div className="font-mono text-[11px] text-text-dim">
              {job.from_day} → {job.to_day} (UTC)
            </div>
            <StatusBadge job={job} />
            <JobNotes job={job} />
            <Progress job={job} />
          </div>
        )}
      />

      {/* The new-restore form. */}
      <SlideOverDrawer
        open={formOpen}
        onOpenChange={setFormOpen}
        title="Restore archived logs"
        subtitle="Loads the chosen days into a staging table. The live tables are not written."
        size="lg"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" type="button" onClick={() => setFormOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              className={DISABLED}
              disabled={!isAdmin || Boolean(draftError)}
              title={!isAdmin ? adminTitle : draftError ?? undefined}
              onClick={() => setStepUp({ kind: 'start' })}
            >
              Start restore…
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <Field label="Stream">
            <Select
              value={draft.stream}
              onChange={(e) => {
                const stream = e.target.value;
                // Only syslog can be re-normalized.
                patch(
                  stream === 'syslog'
                    ? { stream }
                    : { stream, renormalize: false, replace: false },
                );
              }}
            >
              {RESTORE_STREAMS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </Select>
          </Field>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="First day (UTC)">
              <Input
                mono
                type="date"
                value={draft.from}
                onChange={(e) => patch({ from: e.target.value })}
              />
            </Field>
            <Field
              label="Last day (UTC)"
              hint={`Inclusive. At most ${RESTORE_MAX_DAYS} days per restore.`}
            >
              <Input
                mono
                type="date"
                value={draft.to}
                onChange={(e) => patch({ to: e.target.value })}
              />
            </Field>
          </div>

          <Field
            label="Device"
            hint={devicesError ? 'The device list could not be loaded.' : undefined}
          >
            <Select value={draft.deviceId} onChange={(e) => patch({ deviceId: e.target.value })}>
              <option value="">Every device</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </Select>
          </Field>

          <div className="space-y-2 rounded-md border border-border bg-bg-panel p-3">
            <label className="flex items-start gap-2 text-xs text-text">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 rounded accent-accent"
                checked={draft.renormalize}
                disabled={draft.stream !== 'syslog'}
                onChange={(e) =>
                  patch({
                    renormalize: e.target.checked,
                    replace: e.target.checked ? draft.replace : false,
                  })
                }
              />
              <span>
                Re-normalize after loading
                <span className="block text-[11px] text-text-faint">
                  Syslog only: queues a normalized-event backfill over the staged rows. Flows are
                  restored to staging only.
                </span>
              </span>
            </label>
            <label className="flex items-start gap-2 text-xs text-text">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 rounded accent-accent"
                checked={draft.replace}
                disabled={!draft.renormalize}
                onChange={(e) => patch({ replace: e.target.checked })}
              />
              <span>
                Replace existing normalized events
                <span className="block text-[11px] text-text-faint">
                  Rewrites the normalized events those raw rows already have.
                </span>
              </span>
            </label>
            <label className="flex items-start gap-2 text-xs text-text">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 rounded accent-accent"
                checked={draft.fromBucket}
                onChange={(e) => patch({ fromBucket: e.target.checked })}
              />
              <span>
                Select the objects from the bucket
                <span className="block text-[11px] text-text-faint">
                  Reads the sealed months in the bucket instead of the database manifest — for a
                  database that lost its manifest.
                </span>
              </span>
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field
              label="Load rate (rows/s)"
              hint={`${RESTORE_MIN_RATE}–${RESTORE_MAX_RATE}. Blank = ${RESTORE_DEFAULT_RATE}.`}
            >
              <Input
                mono
                type="text"
                inputMode="numeric"
                value={draft.rate}
                onChange={(e) => patch({ rate: e.target.value })}
                placeholder={String(RESTORE_DEFAULT_RATE)}
              />
            </Field>
            <Field
              label="Keep staged rows (days)"
              hint={`1–${RESTORE_MAX_TTL_DAYS}. Blank = ${RESTORE_DEFAULT_TTL_DAYS}. The staging table is dropped after that.`}
            >
              <Input
                mono
                type="text"
                inputMode="numeric"
                value={draft.ttlDays}
                onChange={(e) => patch({ ttlDays: e.target.value })}
                placeholder={String(RESTORE_DEFAULT_TTL_DAYS)}
              />
            </Field>
          </div>

          {draftError && (draft.from || draft.to) ? (
            <p role="alert" className="text-[11px] text-sig-warn-text">
              {draftError}
            </p>
          ) : null}

          {refusal ? (
            <div
              role="alert"
              className="rounded-md border border-sig-crit/40 bg-sig-crit/10 p-3 text-xs text-sig-crit-text"
            >
              <div className="font-semibold">The server refused this restore</div>
              <div className="mt-0.5 break-words">{refusal}</div>
            </div>
          ) : null}

          {estimate ? (
            <div className="rounded-md border border-sig-warn/40 bg-sig-warn/10 p-3 text-xs text-text">
              <div className="font-semibold text-sig-warn-text">Disk estimate</div>
              <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[11px]">
                <dt className="text-text-dim">Rows</dt>
                <dd>{formatNumber(estimate.rows)}</dd>
                <dt className="text-text-dim">Needed</dt>
                <dd>
                  {formatBytes(estimate.bytes)}
                  {estimate.normalized_bytes > 0
                    ? ` (of which ${formatBytes(estimate.normalized_bytes)} normalized events)`
                    : ''}
                </dd>
                <dt className="text-text-dim">Free</dt>
                <dd>
                  {estimate.free_known
                    ? formatBytes(estimate.free_bytes)
                    : 'unknown — no recent measurement of the database volume'}
                </dd>
              </dl>
              <label className="mt-2 flex items-start gap-2 text-xs text-text">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 rounded accent-accent"
                  checked={draft.force}
                  onChange={(e) => patch({ force: e.target.checked })}
                />
                <span>
                  Start anyway (skip the disk-space check)
                  <span className="block text-[11px] text-sig-warn-text">
                    A restore that fills the database volume stops the whole server. The forced
                    start is recorded in the audit log.
                  </span>
                </span>
              </label>
            </div>
          ) : null}
        </div>
      </SlideOverDrawer>

      <ConfirmDialog
        open={!!cancelTarget}
        onOpenChange={(open) => {
          if (!open && !cancelling) setCancelTarget(null);
        }}
        title={`Cancel restore #${cancelTarget?.id ?? ''}?`}
        description="The restore stops. The rows already loaded stay in the staging table until the restore is dropped or expires, and a cancelled restore can be resumed."
        confirmLabel="Cancel restore"
        cancelLabel="Keep running"
        destructive
        pending={cancelling}
        onConfirm={() => void cancelRestore()}
      />

      {stepUp && stepUpProps ? (
        <StepUpAuthDialog
          open
          onOpenChange={(open) => {
            if (!open) setStepUp(null);
          }}
          title={stepUpProps.title}
          description={stepUpProps.description}
          confirmLabel={stepUpProps.confirmLabel}
          danger={stepUpProps.danger}
          totpEnabled={totpEnabled}
          onConfirm={stepUpProps.onConfirm}
        />
      ) : null}
    </section>
  );
}
