import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, XCircle } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { cn, formatDateTime } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';
import {
  commandTone,
  commandTypeLabel,
  isLiveCommand,
  liveCommandCount,
  type ProbeCommand,
  type ProbeCommandTone,
} from '@/lib/probe-commands';

export interface ProbeCommandsDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The collector whose command queue is shown, or null. */
  probe: { id: number; name?: string } | null;
  /** Cancelling a command needs the operator role. */
  canCancel: boolean;
  /** Why Cancel is disabled when `canCancel` is false. */
  cancelDeniedTitle: string;
}

const TONE_CLASS: Record<ProbeCommandTone, string> = {
  ok: 'bg-sig-ok/15 text-sig-ok-text',
  warn: 'bg-sig-warn/15 text-sig-warn-text',
  crit: 'bg-sig-crit/15 text-sig-crit-text',
  mute: 'bg-bg-panel text-text-faint',
};

/**
 * A collector's command queue.
 *
 * The server queues commands for a collector (the heartbeat test, the IPsec
 * steps) and the collector picks them up on its next poll. A command queued
 * for a collector that is offline stays "pending" until it expires; this
 * drawer lists the recent commands and lets an operator cancel one that is
 * still live.
 */
export function ProbeCommandsDrawer({
  open,
  onOpenChange,
  probe,
  canCancel,
  cancelDeniedTitle,
}: ProbeCommandsDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [cancelTarget, setCancelTarget] = useState<ProbeCommand | null>(null);
  const probeId = probe?.id;

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['probe-commands', probeId],
    queryFn: () => apiFetch<ProbeCommand[] | null>(`/admin/api/probes/${probeId}/commands?limit=50`),
    enabled: open && probeId !== undefined,
    // A queued command changes state when the collector polls.
    refetchInterval: open ? 10_000 : false,
  });
  // A Go nil slice arrives as JSON null.
  const commands = data ?? [];
  const live = liveCommandCount(commands);

  const cancelMutation = useMutation({
    mutationFn: async (command: ProbeCommand) =>
      apiFetch(
        `/admin/api/probes/${command.probe_id}/commands/${encodeURIComponent(command.command_id)}`,
        { method: 'DELETE' },
      ),
    onSuccess: () => {
      toast({ title: 'Command cancelled', variant: 'info' });
      setCancelTarget(null);
      queryClient.invalidateQueries({ queryKey: ['probe-commands', probeId] });
    },
    onError: (err: Error) => {
      // 404 = the collector finished it (or it expired) in the meantime.
      toast({ title: 'Command was not cancelled', description: err.message, variant: 'error' });
      setCancelTarget(null);
      queryClient.invalidateQueries({ queryKey: ['probe-commands', probeId] });
    },
  });

  return (
    <>
      <SlideOverDrawer
        open={open}
        onOpenChange={onOpenChange}
        title={`Command queue: ${probe?.name ?? ''}`}
        subtitle="The 50 most recent commands queued for this collector."
        size="lg"
      >
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] text-text-dim">
              {isLoading
                ? 'Loading…'
                : isError
                  ? 'The queue could not be read.'
                  : `${commands.length} shown · ${live} still queued`}
            </span>
            <Button
              variant="secondary"
              type="button"
              onClick={() => void refetch()}
              disabled={isFetching}
              className="inline-flex items-center gap-1.5"
            >
              <RefreshCw className={cn('h-3 w-3', isFetching && 'animate-spin')} aria-hidden="true" />
              Refresh
            </Button>
          </div>

          {isError ? (
            <div
              role="alert"
              className="rounded-md border border-sig-crit/40 bg-sig-crit/5 p-3 text-xs text-text"
            >
              <div className="font-semibold">Could not load the command queue</div>
              <div className="mt-0.5 text-text-dim">
                {error instanceof Error ? error.message : 'The request failed.'}
              </div>
              <Button
                variant="secondary"
                type="button"
                className="mt-2"
                onClick={() => void refetch()}
              >
                Retry
              </Button>
            </div>
          ) : isLoading ? null : commands.length === 0 ? (
            <p className="rounded-md border border-border bg-bg-panel p-4 text-center text-xs text-text-dim">
              No commands have been queued for this collector.
            </p>
          ) : (
            <ul className="space-y-2" aria-label="Queued commands">
              {commands.map((command) => (
                <li
                  key={command.command_id || command.id}
                  className="rounded-md border border-border bg-bg-card p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="text-xs font-semibold text-text">
                        {commandTypeLabel(command.type)}
                      </span>
                      <span
                        className={cn(
                          'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                          TONE_CLASS[commandTone(command.status)],
                        )}
                      >
                        {command.status || 'unknown'}
                      </span>
                    </div>
                    {isLiveCommand(command) ? (
                      <Button
                        variant="secondary"
                        type="button"
                        disabled={!canCancel || cancelMutation.isPending}
                        title={canCancel ? 'Cancel this queued command' : cancelDeniedTitle}
                        aria-label={`Cancel command ${commandTypeLabel(command.type)} queued ${formatDateTime(command.created_at)}`}
                        onClick={() => setCancelTarget(command)}
                        className="inline-flex items-center gap-1 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <XCircle className="h-3 w-3" aria-hidden="true" />
                        Cancel
                      </Button>
                    ) : null}
                  </div>
                  <dl className="mt-2 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] sm:grid-cols-2">
                    <div className="flex gap-1.5">
                      <dt className="text-text-mute">Queued</dt>
                      <dd className="font-mono text-text-dim">{formatDateTime(command.created_at)}</dd>
                    </div>
                    <div className="flex gap-1.5">
                      <dt className="text-text-mute">Expires</dt>
                      <dd className="font-mono text-text-dim">{formatDateTime(command.expires_at)}</dd>
                    </div>
                    <div className="flex gap-1.5">
                      <dt className="text-text-mute">Deliveries</dt>
                      <dd className="font-mono text-text-dim">{command.attempts ?? 0}</dd>
                    </div>
                    <div className="flex gap-1.5">
                      <dt className="text-text-mute">Device</dt>
                      <dd className="font-mono text-text-dim">
                        {command.device_id ? `#${command.device_id}` : 'collector-level'}
                      </dd>
                    </div>
                  </dl>
                  {command.result ? (
                    <pre className="mt-2 max-h-32 overflow-auto whitespace-pre-wrap break-words rounded border border-border bg-bg-panel p-2 font-mono text-[11px] text-text-dim">
                      {command.result}
                    </pre>
                  ) : null}
                  <div className="mt-1 break-all font-mono text-[10px] text-text-faint">
                    {command.command_id}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </SlideOverDrawer>

      <ConfirmDialog
        open={!!cancelTarget}
        onOpenChange={(next) => {
          if (!next && !cancelMutation.isPending) setCancelTarget(null);
        }}
        title="Cancel this queued command?"
        description={
          cancelTarget
            ? `${commandTypeLabel(cancelTarget.type)} is marked expired and the collector will not run it. A command the collector has already picked up may still finish on the device. This cannot be undone.`
            : ''
        }
        confirmLabel="Cancel command"
        cancelLabel="Keep it"
        destructive
        pending={cancelMutation.isPending}
        onConfirm={() => cancelTarget && cancelMutation.mutate(cancelTarget)}
      />
    </>
  );
}
