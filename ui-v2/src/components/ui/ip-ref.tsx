import type { GeoInfo } from '@/lib/geo';
import { cn } from '@/lib/utils';
import { Flag } from './flag';

export type AsnOrgVisibility = 'sr-only' | 'always' | 'xl' | '2xl';

export interface AsnChipProps {
  asn: number | string | null | undefined;
  org?: string | null;
  prefix?: string | null;
  showOrg?: AsnOrgVisibility;
  className?: string;
}

export function formatAsnTitle(
  asnNum: string,
  org?: string | null,
  prefix?: string | null,
): string {
  const parts: string[] = [];
  if (org) parts.push(org);
  parts.push(`AS${asnNum}`);
  if (prefix) parts.push(prefix);
  return parts.join(' · ');
}

/**
 * Non-interactive ASN badge (`<span>` children only so it safely sits inside
 * clickable ranking buttons and table rows). Keeps the organisation in the
 * accessible text (`sr-only` by default, visible from `xl` or always when requested)
 * and keeps the prefix in `title`.
 */
export function AsnChip({
  asn,
  org,
  prefix,
  showOrg = 'sr-only',
  className,
}: AsnChipProps) {
  if (asn == null || asn === '') return null;
  const bare = String(asn).replace(/^AS/i, '').trim();
  if (!bare || Number(bare) === 0 || Number.isNaN(Number(bare))) return null;

  const cleanOrg = org?.trim() || '';
  const title = formatAsnTitle(bare, cleanOrg, prefix?.trim() || '');

  return (
    <span
      title={title}
      className={cn(
        'fwmon-asn inline-flex max-w-full items-center rounded border border-border bg-bg-panel px-1 py-0 font-mono text-[10px] leading-4 text-accent-text',
        className,
      )}
    >
      <span className="shrink-0">AS{bare}</span>
      {cleanOrg ? (
        showOrg === 'always' ? (
          <span className="ml-1 min-w-0 max-w-48 truncate text-text-faint">· {cleanOrg}</span>
        ) : showOrg === 'xl' ? (
          <span className="sr-only xl:not-sr-only xl:ml-1 xl:inline-flex xl:min-w-0">
            {' '}
            <span className="min-w-0 max-w-24 truncate text-text-faint 2xl:max-w-40">
              · {cleanOrg}
            </span>
          </span>
        ) : showOrg === '2xl' ? (
          <span className="sr-only 2xl:not-sr-only 2xl:ml-1 2xl:inline-flex 2xl:min-w-0">
            {' '}
            <span className="min-w-0 max-w-36 truncate text-text-faint">
              · {cleanOrg}
            </span>
          </span>
        ) : (
          <span className="sr-only"> · {cleanOrg}</span>
        )
      ) : null}
    </span>
  );
}

export interface IpRefProps {
  ip: string | null | undefined;
  port?: number | string | null;
  country?: string | null;
  asn?: number | string | null;
  asnOrg?: string | null;
  asnPrefix?: string | null;
  geo?: GeoInfo | null;
  showAsnOrg?: AsnOrgVisibility;
  className?: string;
}

/**
 * Renders an IP (or CIDR) with optional `:port` (omitting `:0`), country flag +
 * faint ISO code, and ASN chip — combining stored sample fields with live GeoIP
 * lookup enrichment (span children only, no interactive controls).
 */
export function IpRef({
  ip,
  port,
  country,
  asn,
  asnOrg,
  asnPrefix,
  geo,
  showAsnOrg = 'sr-only',
  className,
}: IpRefProps) {
  const ipText = ip?.trim() || '—';
  const numPort = port != null && port !== '' ? Number(port) : 0;
  const showPort = Number.isFinite(numPort) && numPort > 0;

  const effectiveCountry = (country?.trim() || geo?.country?.trim() || '').toUpperCase();
  const rawAsn = asn != null && asn !== '' && Number(asn) !== 0 ? asn : geo?.asn;
  const effectiveOrg = asnOrg?.trim() || geo?.asn_org?.trim() || '';
  const effectivePrefix = asnPrefix?.trim() || geo?.asn_prefix?.trim() || '';

  return (
    <span className={cn('inline-flex min-w-0 max-w-full items-center font-mono', className)}>
      {effectiveCountry ? (
        <>
          <Flag code={effectiveCountry} className="mr-1 shrink-0" />
          <span className="mr-1 shrink-0 text-[10px] text-text-faint uppercase">
            {effectiveCountry}
          </span>
        </>
      ) : null}
      <span className="min-w-0 truncate">
        {ipText}
        {showPort ? <span className="text-text-faint">:{numPort}</span> : null}
      </span>
      {rawAsn ? (
        <AsnChip
          asn={rawAsn}
          org={effectiveOrg}
          prefix={effectivePrefix}
          showOrg={showAsnOrg}
          className={cn(
            'ml-1.5',
            showAsnOrg === 'xl'
              ? 'shrink-0 xl:min-w-14 xl:shrink-[99]'
              : showAsnOrg === '2xl'
                ? 'shrink-0 2xl:min-w-14 2xl:shrink-[99]'
                : showAsnOrg === 'always'
                  ? 'min-w-14 shrink-[99]'
                  : 'shrink-0',
          )}
        />
      ) : null}
    </span>
  );
}
