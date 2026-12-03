import { useId } from 'react';
import { usePrefersReducedMotion } from '@/lib/use-reduced-motion';
import { drawnLabel } from '@/lib/bidi';
import { connectionTypeBadge } from '@/lib/connections';

/**
 * The connection bridge.
 *
 * Ports V1's `renderBridge` (cmd/api/static/js/admin-connection-detail.js:
 * 132-174): the source and destination boxes joined by a curved path, with
 * dots travelling along it when the link is up, a glow on a healthy link, and
 * a slow opacity pulse on a down one.
 *
 * The V2 console had no bridge graphic at all - `ui-v2/src` contained no SVG
 * whatsoever - so this is the graphic as well as the motion.
 *
 * The particles are SMIL `<animateMotion>`. That is deliberate (it matches
 * V1 exactly and needs no animation loop), but it has one consequence:
 * **SMIL ignores CSS**, so a `prefers-reduced-motion` media query cannot stop
 * it. The particles are therefore omitted in JavaScript, by not rendering
 * them at all.
 */

export interface ConnectionBridgeProps {
  sourceName?: string;
  destName?: string;
  status?: string;
  /** The connection type: it decides how the link itself is drawn. */
  connectionType?: string;
}

/**
 * How the link is drawn for a connection type: an encapsulated link (a VPN
 * tunnel, an overlay) is dashed, a physical one is solid, and an aggregate is
 * drawn heavier. Its colour is the type's (see `bridgeLineColour`); the two
 * boxes carry the status.
 */
export function bridgeLineStyle(connectionType?: string): { width: number; dash?: string } {
  switch (String(connectionType ?? '').trim().toLowerCase()) {
    case 'ipsec':
    case 'ssl':
    case 'gre':
    case 'tunnel':
      return { width: 2, dash: '8 5' };
    case 'vxlan':
    case 'l3ipvlan':
      return { width: 2, dash: '3 4' };
    case 'lag':
      return { width: 4 };
    case 'ethernet':
    case 'bridge':
    case 'l2vlan':
      return { width: 3 };
    default:
      return { width: 2 };
  }
}

/**
 * The colour of the link: the connection type's own colour, the same one the
 * connections list's type chip uses (V1's `connStyle`), so an IPSec link and
 * an SSL one read differently at a glance. Status stays on the boxes' frames.
 */
export function bridgeLineColour(connectionType?: string): string {
  return connectionTypeBadge(connectionType).colour;
}

function statusColour(status?: string): string {
  const value = String(status ?? '').toLowerCase();
  if (/up|online|active|ok|established/.test(value)) return 'var(--fwmon-sig-ok)';
  if (/down|offline|failed|error/.test(value)) return 'var(--fwmon-sig-crit)';
  return 'var(--fwmon-text-mute)';
}

export function ConnectionBridge({
  sourceName,
  destName,
  status,
  connectionType,
}: ConnectionBridgeProps) {
  const line = bridgeLineStyle(connectionType);
  const lineColour = bridgeLineColour(connectionType);
  const reduced = usePrefersReducedMotion();
  // The path id has to be unique: two bridges on one page would both answer
  // to "#bridge-path" and the particles would travel the wrong one.
  const rawId = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const pathId = `bridge-path-${rawId}`;
  const glowId = `bridge-glow-${rawId}`;

  const value = String(status ?? '').toLowerCase();
  const up = /up|online|active|ok|established/.test(value);
  const down = /down|offline|failed|error/.test(value);
  const edge = statusColour(status);

  return (
    <svg
      className="block w-full"
      height={100}
      viewBox="0 0 700 100"
      role="img"
      aria-label={`${sourceName ?? 'source'} to ${destName ?? 'destination'}, link ${status ?? 'unknown'}`}
    >
      <defs>
        <filter id={glowId} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation={3} result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      <rect
        x={20}
        y={25}
        width={140}
        height={50}
        rx={8}
        style={{ fill: 'var(--fwmon-card-bg)', stroke: edge }}
        strokeWidth={2}
      />
      <text
        x={90}
        y={48}
        textAnchor="middle"
        style={{ fill: 'var(--fwmon-text)' }}
        fontSize={12}
        fontWeight={600}
      >
        {drawnLabel(sourceName || 'source', 16)}
      </text>
      <text x={90} y={64} textAnchor="middle" style={{ fill: 'var(--fwmon-text-faint)' }} fontSize={10}>
        Source
      </text>

      <rect
        x={540}
        y={25}
        width={140}
        height={50}
        rx={8}
        style={{ fill: 'var(--fwmon-card-bg)', stroke: edge }}
        strokeWidth={2}
      />
      <text
        x={610}
        y={48}
        textAnchor="middle"
        style={{ fill: 'var(--fwmon-text)' }}
        fontSize={12}
        fontWeight={600}
      >
        {drawnLabel(destName || 'destination', 16)}
      </text>
      <text x={610} y={64} textAnchor="middle" style={{ fill: 'var(--fwmon-text-faint)' }} fontSize={10}>
        Destination
      </text>

      <path
        id={pathId}
        d="M160,50 Q350,10 540,50"
        fill="none"
        stroke={lineColour}
        strokeWidth={line.width}
        strokeDasharray={line.dash}
        filter={up ? `url(#${glowId})` : undefined}
      >
        {down ? (
          <animate attributeName="opacity" values="1;0.3;1" dur="2s" repeatCount="indefinite" />
        ) : null}
      </path>

      {up && !reduced ? (
        <>
          <circle r={4} fill={lineColour} opacity={0.85}>
            <animateMotion dur="3s" begin="0s" repeatCount="indefinite" fill="freeze">
              <mpath href={`#${pathId}`} />
            </animateMotion>
          </circle>
          <circle r={4} fill={lineColour} opacity={0.85}>
            <animateMotion dur="3s" begin="1.5s" repeatCount="indefinite" fill="freeze">
              <mpath href={`#${pathId}`} />
            </animateMotion>
          </circle>
          <circle r={3} fill={lineColour} opacity={0.7}>
            <animateMotion
              dur="3.5s"
              begin="0.5s"
              repeatCount="indefinite"
              fill="freeze"
              keyPoints="1;0"
              keyTimes="0;1"
              calcMode="linear"
            >
              <mpath href={`#${pathId}`} />
            </animateMotion>
          </circle>
          <circle r={3} fill={lineColour} opacity={0.7}>
            <animateMotion
              dur="3.5s"
              begin="2s"
              repeatCount="indefinite"
              fill="freeze"
              keyPoints="1;0"
              keyTimes="0;1"
              calcMode="linear"
            >
              <mpath href={`#${pathId}`} />
            </animateMotion>
          </circle>
        </>
      ) : null}
    </svg>
  );
}
