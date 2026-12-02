import { useQuery } from '@tanstack/react-query';
import { Pencil, Plus } from 'lucide-react';
import { apiFetch, ApiError } from '@/lib/api';
import { cn, formatDateTime } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { Button } from '@/components/ui/button';
import type { ColumnDef } from '@tanstack/react-table';
import type { EventRuleRecord } from '@/lib/event-rule';

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profile: { id: number; name: string } | null;
  /** Open the rule editor with this profile pre-selected. */
  onAddRule: (profileId: number) => void;
  onEditRule: (rule: EventRuleRecord) => void;
}

/**
 * The rules a profile carries.
 *
 * A rule belongs to exactly one profile (its layer), so this is the only place
 * that answers "which rules does this profile own?". The list is filtered
 * server-side with `?profile_id=`: the server folds the 0-sentinel into the
 * Default profile, so filtering by the Default's real id also returns the
 * unstamped rows.
 */
export function ProfileRulesDrawer({
  open,
  onOpenChange,
  profile,
  onAddRule,
  onEditRule,
}: Props) {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['event-rules', profile?.id ?? 0],
    queryFn: () =>
      apiFetch<EventRuleRecord[]>(
        `/admin/api/event-rules?profile_id=${encodeURIComponent(String(profile?.id ?? 0))}`,
      ),
    enabled: open && !!profile?.id,
  });

  const rules = data ?? [];

  const columns: ColumnDef<EventRuleRecord, any>[] = [
    {
      accessorKey: 'priority',
      header: 'Pri',
      cell: ({ row }) => <span className="font-mono text-[11px]">#{row.original.priority}</span>,
    },
    {
      accessorKey: 'name',
      header: 'Rule',
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className="truncate text-xs font-semibold text-text">{row.original.name}</div>
          <div className="font-mono text-[10px] text-text-faint">
            {row.original.source} · {row.original.vendor_scope || 'any vendor'}
          </div>
        </div>
      ),
    },
    {
      accessorKey: 'action',
      header: 'Action',
      cell: ({ row }) => (
        <span
          className={cn(
            'rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
            row.original.action === 'suppress'
              ? 'bg-sig-warn/15 text-sig-warn-text'
              : 'bg-sig-crit/15 text-sig-crit-text',
          )}
        >
          {row.original.action}
        </span>
      ),
    },
    {
      accessorKey: 'severity',
      header: 'Severity',
      cell: ({ row }) => (
        <span className="font-mono text-[11px] text-text-dim">
          {row.original.severity || '—'}
        </span>
      ),
    },
    {
      accessorKey: 'hit_count',
      header: 'Hits',
      cell: ({ row }) => (
        <span className="font-mono text-[11px] text-text-dim" title="Times the rule has matched">
          {row.original.hit_count ?? 0}
        </span>
      ),
    },
    {
      accessorKey: 'last_hit_at',
      header: 'Last hit',
      cell: ({ row }) => (
        <span className="font-mono text-[11px] text-text-dim">
          {row.original.last_hit_at ? formatDateTime(row.original.last_hit_at) : '—'}
        </span>
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: ({ row }) => (
        <button
          type="button"
          onClick={() => onEditRule(row.original)}
          aria-label={`Edit ${row.original.name}`}
          className="rounded border border-border bg-bg-panel p-1 text-text-dim hover:text-text"
        >
          <Pencil className="h-3.5 w-3.5" />
        </button>
      ),
    },
  ];

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={profile ? `Rules — ${profile.name}` : 'Profile rules'}
      subtitle="The rules that live in this profile's layer. A rule runs in its profile's layer: Device > Site > Default."
      size="xl"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <span className="text-[11px] text-text-faint">
            {rules.length} rule{rules.length === 1 ? '' : 's'} in this profile
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              type="button"
              onClick={() => onOpenChange(false)}
            >
              Close
            </Button>
            {profile && (
              <Button
                type="button"
                onClick={() => {
                  onOpenChange(false);
                  onAddRule(profile.id);
                }}
              >
                <Plus className="h-3.5 w-3.5" />
                Add rule
              </Button>
            )}
          </div>
        </div>
      }
    >
      {isError ? (
        <div
          role="alert"
          className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 p-3 text-xs text-sig-crit-text"
        >
          Could not load the rules of this profile.
          {error instanceof ApiError ? ` ${error.message}` : ''}{' '}
          <button
            type="button"
            onClick={() => void refetch()}
            className="underline underline-offset-2"
          >
            Retry
          </button>
        </div>
      ) : (
        <ResponsiveDataView
          data={rules}
          columns={columns}
          isLoading={isLoading}
          getRowId={(row) => String(row.id)}
          emptyTitle="This profile carries no rules yet."
          emptyDescription="Add a rule and it runs in this profile's layer."
          renderMobileCard={(rule) => (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-text">{rule.name}</span>
                <span className="font-mono text-[10px] uppercase text-text-faint">
                  {rule.action}
                </span>
              </div>
              <div className="font-mono text-[11px] text-text-faint">
                #{rule.priority} · {rule.source} · {rule.hit_count ?? 0} hits
              </div>
              <button
                type="button"
                onClick={() => onEditRule(rule)}
                className="inline-flex items-center gap-1.5 rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text"
              >
                <Pencil className="h-3.5 w-3.5" />
                Edit
              </button>
            </div>
          )}
        />
      )}
    </SlideOverDrawer>
  );
}
