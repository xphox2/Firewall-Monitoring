import { cn } from '@/lib/utils';
import type { FilterLoadNotice } from '@/lib/filter-load';

/**
 * The notice of a load that did not land: cancelled, failed, or a refresh
 * that failed. The results it refers to stay on screen; Retry re-runs the
 * load and Dismiss hides the notice. (V1's `chartNotice`.)
 */
export function LoadNotice({
  notice,
  className,
}: {
  notice: FilterLoadNotice | null | undefined;
  className?: string;
}) {
  if (!notice) return null;
  return (
    <div
      role="alert"
      data-testid="load-notice"
      className={cn(
        'flex flex-wrap items-center gap-2 rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-1.5 text-[11px] text-sig-warn-text',
        className,
      )}
    >
      <span className="min-w-0 flex-1">{notice.message}</span>
      {notice.onRetry ? (
        <button
          type="button"
          onClick={notice.onRetry}
          className="rounded border border-sig-warn/40 bg-bg-panel px-2 py-0.5 font-semibold"
        >
          Retry
        </button>
      ) : null}
      {notice.onDismiss ? (
        <button
          type="button"
          onClick={notice.onDismiss}
          className="rounded border border-sig-warn/40 bg-bg-panel px-2 py-0.5 font-semibold"
        >
          Dismiss
        </button>
      ) : null}
    </div>
  );
}
