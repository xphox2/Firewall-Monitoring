import { Fragment, useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  deviceMatchedTunnels,
  deviceOpenAlertsPath,
  formatUpDuration,
  linkState,
  offnetPeers,
  type VpnMapDevice,
} from '@/lib/topology';
import { LinkTelemetryChart } from '@/components/topology/link-telemetry-chart';

export interface MapPanelDevice {
  id: number;
  name: string;
  ip_address?: string;
  status?: string;
  vendor?: string;
}

/** What the panel under the map shows for the selected device. */
export type MapPanelMode = 'device' | 'offnet';

function StateChip({ status }: { status: string }) {
  const state = linkState(status);
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
        state === 'up'
          ? 'bg-sig-ok/15 text-sig-ok-text'
          : state === 'down'
            ? 'bg-sig-crit/15 text-sig-crit-text'
            : 'bg-bg-panel text-text-faint',
      )}
    >
      {status || 'unknown'}
    </span>
  );
}

const NO_DURATION_TITLE =
  'This device does not report how long a tunnel has been up (only OPNsense reports a real duration).';

function UpFor({ seconds }: { seconds: number | null }) {
  if (seconds === null) {
    return (
      <span className="text-text-faint" title={NO_DURATION_TITLE}>
        —
      </span>
    );
  }
  return <span>{formatUpDuration(seconds)}</span>;
}

/**
 * The tunnel inventory of ONE device, shown under the map so the map itself
 * (zoom, expanded bundles, positions) stays as the operator left it.
 *
 * It answers the two questions the map can no longer answer on its own: which
 * tunnels does this device hold to other monitored devices, and WHO is behind
 * its aggregated "N connected" line. The off-net list uses the line's own rule
 * (offnetPeers), so the list and the count on the line always agree.
 */
export function MapVpnPanel({
  device,
  vpn,
  mode,
  loadError = null,
  onClose,
}: {
  device: MapPanelDevice;
  vpn: VpnMapDevice | undefined;
  mode: MapPanelMode;
  /**
   * The tunnel read failed: with no copy at all ('no-copy') an empty list
   * would be a false "none"; with an older copy ('stale') it is shown, said
   * to be old.
   */
  loadError?: 'no-copy' | 'stale' | null;
  onClose: () => void;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const matched = useMemo(
    () => deviceMatchedTunnels(vpn?.tunnels, device.vendor),
    [vpn, device.vendor],
  );
  const peers = useMemo(() => offnetPeers(vpn?.tunnels, device.vendor), [vpn, device.vendor]);

  const up = matched.filter((tunnel) => linkState(tunnel.status) === 'up').length;
  // With no copy at all, a failed read has nothing to list: saying "no
  // tunnels" or "nobody connected" would be false.
  const unknown = loadError === 'no-copy';
  const showMatched = mode === 'device' && !unknown;

  return (
    <section
      className="rounded-xl border border-border bg-bg-card"
      aria-label={`${device.name} ${mode === 'offnet' ? 'off-net peers' : 'VPN tunnels'}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <h3 className="font-semibold text-text">
            {device.name} — {mode === 'offnet' ? 'Off-net peers' : 'VPN tunnels'}
          </h3>
          {device.ip_address && (
            <span className="font-mono text-[11px] text-text-faint">{device.ip_address}</span>
          )}
          {!unknown && (
            <span className="text-[11px] text-text-dim">
              {showMatched ? `${up} up / ${matched.length - up} not up · ` : ''}
              {peers.length} off-net connected
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          <Link
            to={`/devices/${device.id}`}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text hover:bg-bg-hover"
          >
            Open device
          </Link>
          <Link
            to={deviceOpenAlertsPath(device.id)}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text hover:bg-bg-hover"
          >
            Open alerts
          </Link>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close the tunnel panel"
            className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="space-y-4 p-3.5">
        {loadError && (
          <p
            role="alert"
            className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-[11px] text-sig-crit-text"
          >
            {unknown
              ? 'Could not load the tunnels of this device. Use Retry above the map.'
              : 'The tunnels could not be refreshed: this is the last copy that loaded.'}
          </p>
        )}
        {showMatched && (
          <div>
            <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-text-dim">
              Tunnels to monitored devices ({matched.length})
            </h4>
            {matched.length === 0 ? (
              <p className="text-[11px] text-text-faint">
                This device has no tunnel to another monitored device.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                      <th scope="col" className="px-2 py-1.5">Tunnel</th>
                      <th scope="col" className="px-2 py-1.5">Type</th>
                      <th scope="col" className="px-2 py-1.5">Interface</th>
                      <th scope="col" className="px-2 py-1.5">Mode</th>
                      <th scope="col" className="px-2 py-1.5">Status</th>
                      <th scope="col" className="px-2 py-1.5">Remote IP</th>
                      <th scope="col" className="px-2 py-1.5">Destination</th>
                      <th scope="col" className="px-2 py-1.5 text-right">Up for</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {matched.map((tunnel) => {
                      const open = expanded === tunnel.key;
                      return (
                        <Fragment key={tunnel.key}>
                          <tr>
                            <td className="px-2 py-1.5 font-mono text-[11px] text-text">
                              <button
                                type="button"
                                aria-expanded={open}
                                onClick={() => setExpanded(open ? null : tunnel.key)}
                                className="inline-flex items-center gap-1 text-left hover:text-accent-text"
                                title="Show this tunnel's traffic"
                              >
                                {open ? (
                                  <ChevronDown className="h-3 w-3 shrink-0" />
                                ) : (
                                  <ChevronRight className="h-3 w-3 shrink-0" />
                                )}
                                {tunnel.label}
                                {tunnel.rows > 1 && (
                                  <span className="font-normal text-text-faint">
                                    ({tunnel.rows} rows)
                                  </span>
                                )}
                              </button>
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[10px] uppercase text-text-faint">
                              {tunnel.tunnelType || 'ipsec'}
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[10px] text-text-faint">
                              {tunnel.interfaceName || '—'}
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[10px] text-text-faint">
                              {tunnel.mode || '—'}
                            </td>
                            <td className="px-2 py-1.5">
                              <StateChip status={tunnel.status} />
                            </td>
                            <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                              {tunnel.remoteIp || '—'}
                            </td>
                            <td className="px-2 py-1.5 text-[11px]">
                              <Link
                                to={`/devices/${tunnel.peerDeviceId}`}
                                className="text-accent-text hover:underline"
                              >
                                {tunnel.peerName || `Device #${tunnel.peerDeviceId}`}
                              </Link>
                            </td>
                            <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                              <UpFor seconds={tunnel.upSeconds} />
                            </td>
                          </tr>
                          {open && (
                            <tr>
                              <td colSpan={8} className="bg-bg-panel/40 px-3 py-2.5">
                                <LinkTelemetryChart
                                  source={{ kind: 'tunnel', deviceId: device.id, group: tunnel.label }}
                                  title={`${tunnel.label} as ${device.name} reports it`}
                                />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {!unknown && (
          <div>
            <h4 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-text-dim">
              Off-net peers connected now ({peers.length})
            </h4>
            {peers.length === 0 ? (
              <p className="text-[11px] text-text-faint">
                Nobody is connected. A dial-up or remote-access tunnel that is configured but idle is
                not listed, and is not a fault.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                      <th scope="col" className="px-2 py-1.5">Remote address</th>
                      <th scope="col" className="px-2 py-1.5">Tunnel</th>
                      <th scope="col" className="px-2 py-1.5">Type</th>
                      <th scope="col" className="px-2 py-1.5 text-right">Connected for</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {peers.map((peer) => (
                      <tr key={peer.key}>
                        <td className="px-2 py-1.5 font-mono text-[11px] text-text">
                          {peer.remoteIp || '—'}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[11px] text-text-dim">
                          {peer.tunnelName}
                          {peer.tunnelGroup && peer.tunnelGroup !== peer.tunnelName && (
                            <span className="ml-1 text-text-faint">via {peer.tunnelGroup}</span>
                          )}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[10px] uppercase text-text-faint">
                          {peer.tunnelType || '—'}
                        </td>
                        <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                          <UpFor seconds={peer.upSeconds} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
