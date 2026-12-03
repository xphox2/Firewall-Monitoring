import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { X } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { FilterBar, FilterButton, FilterInput, FilterSelect } from '@/components/ui/filter-bar';
import { ACTIVITY_NAMES, actionLabel, activityLabel, classLabel } from '@/lib/events';
import { FilterChips, type FilterChip } from '@/components/ui/filter-chips';
import { isIpOrCidr, type EventFilters } from '@/lib/event-filters';
import { useDebouncedText } from '@/lib/use-debounced-text';
import { deviceOptionLabel } from '@/lib/device-label';

interface DeviceOption {
  id: number;
  name: string;
  site_id?: number | null;
  retired_at?: string | null;
}

interface DebouncedFilterInputProps {
  value: string;
  onCommit: (next: string) => void;
  label: string;
  placeholder: string;
  /** Text this refuses is never applied (a half-typed address). */
  validate?: (value: string) => boolean;
  invalidTitle?: string;
}

/**
 * A text filter that is applied when the operator pauses (400 ms), on Enter
 * or on blur - not once per keystroke.
 */
function DebouncedFilterInput({
  value,
  onCommit,
  label,
  placeholder,
  validate,
  invalidTitle,
}: DebouncedFilterInputProps) {
  const { draft, setDraft, flush, invalid } = useDebouncedText(value, onCommit, { validate });
  return (
    <FilterInput
      type="text"
      value={draft}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={flush}
      onKeyDown={(e) => {
        if (e.key === 'Enter') flush();
      }}
      placeholder={placeholder}
      aria-label={label}
      aria-invalid={invalid || undefined}
      title={invalid ? invalidTitle : undefined}
    />
  );
}

/** The chip name of a text filter. */
const CHIP_NAMES: Partial<Record<keyof EventFilters, string>> = {
  severity: 'Severity',
  adminUser: 'Admin user',
  sigName: 'Signature',
  tunnelName: 'Tunnel',
  wanName: 'WAN',
  ruleKey: 'Rule',
  srcIp: 'Source',
  dstIp: 'Destination',
};

interface ProbeOption {
  id: number;
  name: string;
}

interface SiteOption {
  id: number;
  name: string;
}

export interface EventFilterBarProps {
  filters: EventFilters;
  onChange: (next: EventFilters) => void;
  /** The site's filters are not accepted by the security-events endpoint. */
  withSite?: boolean;
  /** The net events only: the rule key and the destination address. */
  withRuleKey?: boolean;
  withDestination?: boolean;
  /** The security events only: the substring filters. */
  withSecText?: boolean;
  /**
   * The event streams only: the activity filter.
   *
   * The syslog and trap endpoints do NOT accept an `activity` parameter, so
   * offering the control there would be a control that silently does
   * nothing — the selection would snap straight back.
   */
  withActivity?: boolean;
  /**
   * The probe filter.
   *
   * The trap endpoint has no probe parameter, so the traps page turns this
   * off: a select whose choice the server ignores snaps straight back.
   */
  withProbe?: boolean;
  /** Page selects that come first — the security class and severity. */
  leading?: React.ReactNode;
  /** Page controls rendered after the bar's own selects. */
  children?: React.ReactNode;
  /** The page's free-text search, placed before the bar's own text boxes. */
  search?: React.ReactNode;
  /** Right-aligned at the end of the row — the manual refresh. */
  trailing?: React.ReactNode;
  /**
   * How many filters the PAGE holds outside `filters`.
   *
   * The bar only counts its own fields, so a page with a severity or a
   * search of its own passes the count here — otherwise "Clear" does not
   * appear while such a filter is the only one set.
   */
  extraActiveCount?: number;
  /**
   * Chips for the filters the PAGE holds outside `filters` (a severity, a
   * search), shown after the bar's own in the active-filter strip.
   */
  extraChips?: FilterChip[];
  testId?: string;
  /**
   * Called when the operator clears the bar.
   *
   * The bar only knows its OWN fields, so the default is to clear those.
   * A page that holds filters elsewhere — the net tab keeps the action and
   * the source address in their own state — passes this so "Clear" resets
   * everything the operator can see.
   */
  onClear?: () => void;
  className?: string;
}

/**
 * The event filters.
 *
 * The console offered two of the server's eight net-event filters and two
 * of the eleven security-event filters. The rest were simply not in the
 * console: an operator could not narrow either stream by device, probe,
 * site or rule.
 *
 * The numeric filters are only sent when they parse, because the server
 * rejects a non-numeric one with a 400 rather than ignoring it.
 */
export function EventFilterBar({
  filters,
  onChange,
  withSite = false,
  withRuleKey = false,
  withDestination = false,
  withSecText = false,
  withActivity = false,
  withProbe = true,
  leading,
  children,
  search,
  trailing,
  extraActiveCount = 0,
  extraChips = [],
  testId,
  onClear,
  className,
}: EventFilterBarProps) {
  const { data: devices } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<DeviceOption[]>('/admin/api/devices'),
    staleTime: 300_000,
  });

  const { data: probes } = useQuery({
    queryKey: ['probes'],
    queryFn: () => apiFetch<ProbeOption[]>('/admin/api/probes'),
    staleTime: 300_000,
    enabled: withProbe,
  });

  const { data: sites } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<SiteOption[]>('/admin/api/sites'),
    staleTime: 300_000,
    enabled: withSite,
  });

  const set = (patch: Partial<EventFilters>) => onChange({ ...filters, ...patch });
  // Clear also discards text that was typed but not applied yet: the boxes
  // are remounted, so a pending draft cannot come back after the pause.
  const [clearCount, setClearCount] = useState(0);

  const active = useMemo(
    () =>
      Object.entries(filters).filter(
        ([, value]) => value !== undefined && value !== null && String(value).trim() !== '',
      ).length,
    [filters],
  );

  const total = active + extraActiveCount;

  const text = (
    label: string,
    key: keyof EventFilters,
    placeholder: string,
    address = false,
  ) => (
    <DebouncedFilterInput
      key={`${key}-${clearCount}`}
      value={String(filters[key] ?? '')}
      onCommit={(next) => set({ [key]: next } as Partial<EventFilters>)}
      placeholder={placeholder}
      label={label}
      // The server answers a malformed address with a 400, so a half-typed
      // one is not applied - and does not count as an active filter.
      validate={address ? isIpOrCidr : undefined}
      invalidTitle={address ? 'Enter a full IP address or a CIDR' : undefined}
    />
  );

  const deviceList = devices ?? [];
  const siteList = sites ?? [];
  const probeList = probes ?? [];
  // A linked id the list does not hold still needs its option, or the select
  // would read "All ..." while the list is filtered.
  const unknownOption = (
    id: string | undefined,
    list: Array<{ id: number }>,
    noun: string,
  ) =>
    id && !list.some((item) => String(item.id) === id) ? (
      <option value={id}>
        {noun} #{id}
      </option>
    ) : null;

  const clearAll = () => {
    setClearCount((count) => count + 1);
    onChange({});
    onClear?.();
  };

  // The active-filter strip: one removable chip per filter, named the way
  // the operator picked it (the device's name, not its id).
  const chipLabel = (key: keyof EventFilters, value: string): string => {
    const find = (list: Array<{ id: number; name: string }>) =>
      list.find((item) => String(item.id) === value);
    switch (key) {
      case 'deviceId': {
        const device = deviceList.find((d) => String(d.id) === value);
        return `Device: ${device ? deviceOptionLabel(device) : `#${value}`}`;
      }
      case 'probeId':
        return `Probe: ${find(probeList)?.name ?? `#${value}`}`;
      case 'siteId':
        return `Site: ${find(siteList)?.name ?? `#${value}`}`;
      case 'activity':
        return `Activity: ${activityLabel(Number(value))}`;
      case 'action':
        return `Action: ${actionLabel(Number(value))}`;
      case 'class':
        return `Class: ${classLabel(Number(value))}`;
      default:
        return `${CHIP_NAMES[key] ?? key}: ${value}`;
    }
  };
  const ownChips: FilterChip[] = (Object.keys(filters) as Array<keyof EventFilters>)
    .filter((key) => {
      const value = filters[key];
      return value !== undefined && value !== null && String(value).trim() !== '';
    })
    .map((key) => ({
      key,
      label: chipLabel(key, String(filters[key])),
      onRemove: () => set({ [key]: '' } as Partial<EventFilters>),
    }));
  const chips = [...ownChips, ...extraChips];

  /*
   * The order is the same on every page, so an operator finds each control
   * where they expect it: the selects, then the page's own controls, then the free-text boxes,
   * then Clear, and the refresh at the far end of the row.
   */
  return (
    <>
      <FilterBar testId={testId} className={className}>
        {leading}

        {withSite ? (
          <FilterSelect
            value={filters.siteId ?? ''}
            onChange={(e) => set({ siteId: e.target.value })}
            aria-label="Filter by site"
          >
            <option value="">All sites</option>
            {unknownOption(filters.siteId, siteList, 'Site')}
            {siteList.map((s) => (
              <option key={s.id} value={String(s.id)}>
                {s.name}
              </option>
            ))}
          </FilterSelect>
        ) : null}

        <FilterSelect
          value={filters.deviceId ?? ''}
          onChange={(e) => set({ deviceId: e.target.value })}
          aria-label="Filter by device"
        >
          <option value="">All devices</option>
          {unknownOption(filters.deviceId, deviceList, 'Device')}
          {deviceList.map((d) => (
            <option key={d.id} value={String(d.id)}>
              {deviceOptionLabel(d)}
            </option>
          ))}
        </FilterSelect>

        {withProbe ? (
          <FilterSelect
            value={filters.probeId ?? ''}
            onChange={(e) => set({ probeId: e.target.value })}
            aria-label="Filter by probe"
          >
            <option value="">All probes</option>
            {unknownOption(filters.probeId, probeList, 'Probe')}
            {probeList.map((p) => (
              <option key={p.id} value={String(p.id)}>
                {p.name}
              </option>
            ))}
          </FilterSelect>
        ) : null}

        {withActivity ? (
          <FilterSelect
            value={filters.activity ?? ''}
            onChange={(e) => set({ activity: e.target.value })}
            aria-label="Filter by activity"
          >
            <option value="">Any activity</option>
            {Object.entries(ACTIVITY_NAMES).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </FilterSelect>
        ) : null}

        {children}
        {search}

        {withDestination
          ? text('Filter by destination address', 'dstIp', 'dst IP or CIDR', true)
          : null}
        {withRuleKey ? text('Filter by rule key', 'ruleKey', 'rule key') : null}
        {withSecText ? (
          <>
            {text('Filter by admin user', 'adminUser', 'admin user')}
            {text('Filter by signature', 'sigName', 'signature')}
            {text('Filter by tunnel', 'tunnelName', 'tunnel')}
            {text('Filter by WAN interface', 'wanName', 'wan')}
          </>
        ) : null}

        {total > 0 ? (
          <FilterButton onClick={clearAll}>
            <X className="h-3 w-3" aria-hidden="true" />
            Clear {total}
          </FilterButton>
        ) : null}

        {trailing ? <div className="ml-auto flex items-center gap-1.5">{trailing}</div> : null}
      </FilterBar>
      <FilterChips
        chips={chips}
        onClearAll={clearAll}
        testId={testId ? `${testId}-chips` : undefined}
      />
    </>
  );
}
