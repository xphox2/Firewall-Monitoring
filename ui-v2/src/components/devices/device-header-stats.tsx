import { cn } from '@/lib/utils';
import {
  deviceHeaderTiles,
  type DeviceSystemStatus,
  type HeaderTile,
} from '@/lib/device-detail';

/**
 * The tiles above the device page's tabs.
 *
 * V1 drew them in the device detail page's header, and only for the fields
 * the device actually reports (cmd/api/static/js/admin-device-detail.js:
 * 336-420). V2 had them on the Resources tab only, so the numbers a device
 * page is opened FOR — how many sessions, how long since the reboot — were
 * one click away.
 */
export function DeviceHeaderStats({
  status,
  isLoading = false,
}: {
  status: DeviceSystemStatus | null | undefined;
  isLoading?: boolean;
}) {
  if (isLoading) {
    return (
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {Array.from({ length: 6 }).map((_, idx) => (
          <div
            key={idx}
            className="h-[68px] animate-pulse rounded-xl border border-border bg-bg-card"
            aria-hidden="true"
          />
        ))}
      </div>
    );
  }

  const tiles = deviceHeaderTiles(status);
  // No system status yet: the telemetry tier below already says so.
  if (tiles.length === 0) return null;

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
      {tiles.map((tile) => (
        <Tile key={tile.key} tile={tile} />
      ))}
    </div>
  );
}

function Tile({ tile }: { tile: HeaderTile }) {
  return (
    <div className="rounded-xl border border-border bg-bg-card p-3">
      <div className="text-[10px] font-medium uppercase tracking-wide text-text-faint">
        {tile.label}
      </div>
      <div
        className={cn(
          'mt-0.5 break-words font-mono text-sm font-semibold text-text',
          // The session-rate tile carries four numbers; it needs the room.
          tile.key === 'session-rate' && 'text-[11px] leading-tight',
        )}
        title={tile.hint}
      >
        {tile.value}
      </div>
      {tile.hint ? <div className="text-[10px] text-text-faint">{tile.hint}</div> : null}
    </div>
  );
}
