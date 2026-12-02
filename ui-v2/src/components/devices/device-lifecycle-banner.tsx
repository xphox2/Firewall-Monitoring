import { Archive, RotateCcw, Trash2, X } from 'lucide-react';
import { cn, formatDateTime } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import type { PurgeJob } from '@/components/devices/purge-device-dialog';

/**
 * The retired-device banner.
 *
 * A retired device is not polled any more: its stored status is frozen at
 * whatever it was when it was retired, so the banner — not the status badge
 * — is what says the device is out of service, and the banner carries the
 * two things an operator can do about it (restore it, or purge it for good)
 * plus the escape hatch from a purge that is already running (V1's retired
 * banner: cmd/api/static/js/admin-device-detail.js:296-320 and
 * cmd/api/static/js/admin-main.js:540-545).
 */
export function DeviceLifecycleBanner({
  retiredAt,
  purgeJob,
  isAdmin,
  restorePending = false,
  purgePending = false,
  onRestore,
  onPurge,
  onCancelPurge,
  canRestore = true,
  restoreReason,
}: {
  /** When the device was retired, or null when it is active. */
  retiredAt: string | null | undefined;
  /** The purge job running for this device, if any. */
  purgeJob?: PurgeJob | null;
  /** Admin-only: a permanent purge is an admin action. */
  isAdmin: boolean;
  restorePending?: boolean;
  purgePending?: boolean;
  onRestore: () => void;
  onPurge: () => void;
  onCancelPurge?: () => void;
  /** False for a viewer: restoring a device is an operator action. */
  canRestore?: boolean;
  /** Why Restore is disabled, for its title. */
  restoreReason?: string;
}) {
  if (!retiredAt) return null;

  // `cancelling` is still a purge at work: the worker was told to stop and
  // has not stopped yet.
  const cancelling = purgeJob?.status === 'cancelling';
  const purging =
    purgeJob?.status === 'pending' || purgeJob?.status === 'running' || cancelling;

  return (
    <div
      role="status"
      className="rounded-xl border border-sig-warn/40 bg-sig-warn/5 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="flex items-center gap-2 text-xs font-semibold text-sig-warn-text">
            <Archive className="h-3.5 w-3.5" aria-hidden="true" />
            This device is retired
          </h2>
          <p className="mt-1 text-[11px] text-text-dim">
            Retired {formatDateTime(retiredAt)}. Polling has stopped; every row of telemetry,
            alerts and configuration history is preserved and stays attached to this device.
          </p>
          {purging && purgeJob ? (
            <p className="mt-1 text-[11px] text-sig-warn-text">
              A purge job is {purgeJob.status} — {purgeJob.rows_deleted.toLocaleString()} row(s)
              deleted, {purgeJob.tables_done}/{purgeJob.tables_total} table(s) done
              {purgeJob.current_table ? ` (on ${purgeJob.current_table})` : ''}.
            </p>
          ) : purgeJob && (purgeJob.status === 'failed' || purgeJob.status === 'cancelled') ? (
            // What a stopped purge leaves behind (V1's banner said the same).
            <p className="mt-1 text-[11px] text-sig-warn-text">
              The last purge {purgeJob.status === 'failed' ? 'failed' : 'was cancelled'} after{' '}
              {purgeJob.rows_deleted.toLocaleString()} row(s)
              {purgeJob.error ? `: ${purgeJob.error}` : ''}. Rows already removed are gone; purge
              permanently again to resume.
            </p>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {purging ? (
            <Button
              variant="secondary"
              onClick={onCancelPurge}
              disabled={!onCancelPurge || cancelling}
              title={cancelling ? 'The purge is already being cancelled' : 'Cancel the running purge'}
            >
              <X className="h-3.5 w-3.5" /> {cancelling ? 'Cancelling…' : 'Cancel purge'}
            </Button>
          ) : (
            <Button
              variant="secondary"
              onClick={onPurge}
              disabled={!isAdmin || purgePending}
              title={
                isAdmin
                  ? 'Permanently delete this device and all its history'
                  : 'Admin only — a permanent purge is an admin action'
              }
              className={cn(!isAdmin && 'opacity-60')}
            >
              <Trash2 className="h-3.5 w-3.5" /> Purge permanently
            </Button>
          )}
          <Button
            onClick={onRestore}
            disabled={restorePending || purging || !canRestore}
            title={
              !canRestore
                ? restoreReason
                : purging
                  ? 'A purge is running — cancel it first'
                  : undefined
            }
          >
            <RotateCcw className="h-3.5 w-3.5" />
            {restorePending ? 'Restoring…' : 'Restore device'}
          </Button>
        </div>
      </div>
    </div>
  );
}
