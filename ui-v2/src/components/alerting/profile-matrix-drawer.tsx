import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { apiFetch, ApiError } from '@/lib/api';
import { cn } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { useToast } from '@/components/ui/toast';
import {
  buildTogglePayload,
  dirtyToggleCount,
  familyCounts,
  groupTypes,
  matrixFromToggles,
  matrixRowHint,
  setFamilyMode,
  toggleCollapsedFamily,
  type AlertTypeInfo,
  type ToggleMode,
} from '@/lib/event-profiles';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { useRouteGate } from '@/lib/role-gate';

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profile: { id: number; name: string; is_default?: boolean } | null;
  types: AlertTypeInfo[];
  /** The registry request's error, when it failed. */
  typesError?: unknown;
  onRetryTypes?: () => void;
  onSaved: () => void;
  /** Open the rule that customizes this alert type (severity, cooldown, routing). */
  onOpenRule?: (alertType: string) => void;
}

/** A question the drawer asks before it does something fleet-wide or lossy. */
type Pending =
  | { kind: 'family-off'; family: string; types: AlertTypeInfo[] }
  | { kind: 'save'; offs: number }
  | { kind: 'discard' };

const MODES: Array<{ mode: ToggleMode; label: string }> = [
  { mode: 'on', label: 'On' },
  { mode: 'inherit', label: 'Inherit' },
  { mode: 'off', label: 'Off' },
];

const MODE_STYLE: Record<ToggleMode, string> = {
  on: 'bg-sig-ok/20 text-sig-ok-text border-sig-ok/40',
  inherit: 'bg-bg-panel text-text-dim border-border',
  off: 'bg-sig-crit/20 text-sig-crit-text border-sig-crit/40',
};

export function ProfileMatrixDrawer({
  open,
  onOpenChange,
  profile,
  types,
  typesError,
  onRetryTypes,
  onSaved,
  onOpenRule,
}: Props) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [matrix, setMatrix] = useState<Map<string, ToggleMode>>(new Map());
  const [baseline, setBaseline] = useState<Map<string, ToggleMode>>(new Map());
  const [search, setSearch] = useState('');
  const [saving, setSaving] = useState(false);
  // A toggle Off silences an alert type for a whole scope: admin-only.
  const saveGate = useRouteGate('PUT', '/admin/api/event-rule-profiles/:id/toggles');
  const [pending, setPending] = useState<Pending | null>(null);
  // Families folded away by the operator. Per profile, and ignored while a
  // filter is typed so a match is never hidden inside a folded family.
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  // The Default profile is the root of the chain: there is nothing to inherit
  // from, so "Inherit" means On there and is not offered.
  const isRoot = !!profile?.is_default;
  const initKeyRef = useRef<string>('');
  const dataRef = useRef<unknown>(null);
  const dirty = dirtyToggleCount(types, matrix, baseline);

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['event-profile', profile?.id],
    queryFn: () =>
      apiFetch<{ toggles?: Array<{ alert_type: string; enabled: boolean }> }>(
        `/admin/api/event-rule-profiles/${profile?.id}`,
      ),
    enabled: open && !!profile?.id,
  });

  useEffect(() => {
    setCollapsed(new Set());
  }, [profile?.id, open]);

  useEffect(() => {
    if (!open) {
      initKeyRef.current = '';
      dataRef.current = null;
      setSearch('');
      setPending(null);
      // Drop the edits with the drawer: the "never re-initialise while dirty"
      // guard below would otherwise keep a discarded matrix — and show it for
      // the NEXT profile that is opened.
      setMatrix(new Map());
      setBaseline(new Map());
    }
  }, [open]);

  // Re-initialise when the profile/registry changes, and also when a refetch
  // delivers new data while there are no unsaved edits. The old guard keyed
  // only on the profile id, so a stale cached response could be shown after a
  // save and a later save would silently revert it.
  const initKey = `${profile?.id ?? 0}:${types.length}`;
  useEffect(() => {
    if (!open || !data || profile?.id == null || types.length === 0) return;
    const dataChanged = dataRef.current !== data;
    const keyChanged = initKeyRef.current !== initKey;
    // Unsaved edits always win: never re-init while dirty, whichever side
    // changed. (A registry arriving mid-edit keeps the current matrix.)
    if (dirty > 0) return;
    if (!keyChanged && !dataChanged) return;
    const next = matrixFromToggles(types, data.toggles);
    dataRef.current = data;
    initKeyRef.current = initKey;
    setMatrix(next);
    setBaseline(next);
  }, [open, data, types, profile?.id, dirty, initKey]);

  const groups = useMemo(() => groupTypes(types), [types]);
  const familyTypes = useMemo(
    () => new Map(groups.map((group) => [group.family, group.types])),
    [groups],
  );
  const needle = search.trim().toLowerCase();
  const filtered = groups
    .map((group) => ({
      ...group,
      types: group.types.filter(
        (t) =>
          !needle ||
          t.type.toLowerCase().includes(needle) ||
          t.family.toLowerCase().includes(needle) ||
          t.description.toLowerCase().includes(needle),
      ),
    }))
    .filter((group) => group.types.length > 0);

  const knownTypes = useMemo(() => new Set(types.map((t) => t.type)), [types]);
  // Stored rows for types the registry no longer lists are not rendered, but
  // they must survive a full-replace save.
  const unknownToggles = (data?.toggles ?? []).filter((t) => !knownTypes.has(t.alert_type));

  // Closing with unsaved toggles asks first: Esc, the overlay and Cancel all
  // come through here.
  const requestClose = (next: boolean) => {
    if (!next && dirty > 0 && !saving) {
      setPending({ kind: 'discard' });
      return;
    }
    onOpenChange(next);
  };

  // An Off in the Default profile is fleet-wide: every device without a site
  // or device profile stops alerting on the type. Say so before it is saved.
  const requestSave = () => {
    const offs = buildTogglePayload(types, matrix).toggles.filter((t) => !t.enabled).length;
    if (isRoot && offs > 0) {
      setPending({ kind: 'save', offs });
      return;
    }
    void save();
  };

  const requestFamilyMode = (family: string, familyTypes: AlertTypeInfo[], mode: ToggleMode) => {
    if (isRoot && mode === 'off') {
      setPending({ kind: 'family-off', family, types: familyTypes });
      return;
    }
    setMatrix((current) => setFamilyMode(current, familyTypes, mode));
  };

  const save = async () => {
    if (!profile) return;
    setSaving(true);
    try {
      // The server rejects unknown types in the body, and preserves their
      // stored rows itself (ReplaceProfileToggles only replaces the togglable
      // registry), so do not append them here.
      const payload = buildTogglePayload(types, matrix);
      await apiFetch(`/admin/api/event-rule-profiles/${profile.id}/toggles`, {
        method: 'PUT',
        body: payload,
      });
      toast({ title: 'Profile toggles saved', variant: 'success' });
      setBaseline(new Map(matrix));
      await queryClient.invalidateQueries({ queryKey: ['event-profile', profile.id] });
      onSaved();
      onOpenChange(false);
    } catch (err) {
      toast({
        title: 'Could not save toggles',
        description: err instanceof ApiError ? err.message : 'Request failed',
        variant: 'error',
      });
    } finally {
      setSaving(false);
    }
  };

  const setMode = (type: string, mode: ToggleMode) =>
    setMatrix((current) => {
      const next = new Map(current);
      // In the root, "no stored row" already means On: pressing On on such a
      // type goes back to that, instead of counting as a change.
      const stored = baseline.get(type) ?? 'inherit';
      next.set(type, isRoot && mode === 'on' && stored !== 'off' ? stored : mode);
      return next;
    });

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={requestClose}
      title={profile ? `Toggle matrix — ${profile.name}` : 'Toggle matrix'}
      subtitle={
        isRoot
          ? 'This is the root: every alert type resolves here when nothing above overrides it. Turning a type Off here affects every device without a site or device profile.'
          : 'Inherit falls through to the next layer; On/Off override it for this profile.'
      }
      size="xl"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <span className="text-[11px] text-text-dim">
            {dirty === 0
              ? 'No changes'
              : `${dirty} unsaved toggle change${dirty === 1 ? '' : 's'}`}
          </span>
          <div className="flex items-center gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => requestClose(false)}
              
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={dirty === 0 || saving || !saveGate.allowed}
              title={saveGate.reason}
              onClick={requestSave}
              
            >
              {saving ? 'Saving…' : 'Save matrix'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="relative">
          <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-faint" />
          <input
            type="search"
            aria-label="Filter alert types"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter alert types…"
            className="w-full rounded border border-border bg-bg-panel py-1.5 pl-8 pr-3 text-xs text-text focus:border-accent focus:outline-hidden"
          />
        </div>

        {unknownToggles.length > 0 && (
          <div className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
            {unknownToggles.length} stored toggle
            {unknownToggles.length === 1 ? ' uses a type' : 's use types'} the registry no longer
            lists. The server preserves them automatically; they cannot be edited here.
          </div>
        )}

        {isError || (types.length === 0 && typesError) ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
          >
            <span>
              Could not load {isError ? "this profile's toggles" : 'the alert types'}.
              {(isError ? error : typesError) instanceof ApiError
                ? ` ${((isError ? error : typesError) as ApiError).message}`
                : ''}
            </span>
            <button
              type="button"
              onClick={() => (isError ? void refetch() : onRetryTypes?.())}
              className="rounded border border-sig-crit/40 px-2 py-0.5 font-semibold"
            >
              Retry
            </button>
          </div>
        ) : isLoading || types.length === 0 ? (
          <p className="p-6 text-center text-xs text-text-dim">Loading toggles and alert types…</p>
        ) : filtered.length === 0 ? (
          <p className="p-6 text-center text-xs text-text-faint">No alert types match.</p>
        ) : (
          filtered.map((group) => {
            const fullFamily = familyTypes.get(group.family) ?? group.types;
            const counts = familyCounts(fullFamily, matrix);
            const folded = collapsed.has(group.family) && !needle;
            const bodyId = `matrix-family-${group.family.replace(/[^A-Za-z0-9_-]/g, '-')}`;
            return (
              <section key={group.family} className="rounded-lg border border-border bg-bg-card">
                <div
                  className={cn(
                    'flex flex-wrap items-center justify-between gap-2 bg-bg-panel/40 px-3 py-2',
                    !folded && 'border-b border-border',
                  )}
                >
                  <div className="flex items-center gap-2">
                    <h3 className="text-xs font-semibold text-text">
                      <button
                        type="button"
                        aria-expanded={!folded}
                        aria-controls={folded ? undefined : bodyId}
                        disabled={Boolean(needle)}
                        title={needle ? 'Clear the filter to fold families' : undefined}
                        onClick={() =>
                          setCollapsed((current) => toggleCollapsedFamily(current, group.family))
                        }
                        className="inline-flex items-center gap-1 rounded hover:text-accent-text disabled:cursor-default disabled:hover:text-text"
                      >
                        {folded ? (
                          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        {group.family} ({fullFamily.length})
                      </button>
                    </h3>
                    <span className="font-mono text-[10px] text-text-faint">
                      {isRoot
                        ? `${counts.on + counts.inherit} on · ${counts.off} off`
                        : `${counts.on} on · ${counts.off} off · ${counts.inherit} inherit`}
                    </span>
                  </div>
                  <div className="flex items-center gap-1">
                    {MODES.filter(({ mode }) => !(isRoot && mode === 'inherit')).map(
                      ({ mode, label }) => (
                        <button
                          key={mode}
                          type="button"
                          onClick={() => requestFamilyMode(group.family, fullFamily, mode)}
                          className="rounded border border-border bg-bg-panel px-2 py-0.5 text-[10px] font-medium text-text-dim hover:text-text"
                          title={`Set every type in ${group.family} to ${label}`}
                          aria-label={`Set every type in ${group.family} to ${label}`}
                        >
                          All {label}
                        </button>
                      ),
                    )}
                  </div>
                </div>
                {!folded && (
                  <div id={bodyId} className="divide-y divide-border/60">
                    {group.types.map((info) => {
                      const mode = matrix.get(info.type) ?? 'inherit';
                      // In the root, a type with no stored row is On.
                      const shown: ToggleMode = isRoot && mode === 'inherit' ? 'on' : mode;
                      return (
                        <div
                          key={info.type}
                          className="flex flex-col gap-1.5 px-3 py-2 sm:flex-row sm:items-center sm:justify-between"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-[11px] text-text">{info.type}</div>
                            <div className="text-[10px] text-text-faint">{info.description}</div>
                            <div className="text-[10px] text-text-mute">
                              {matrixRowHint(isRoot, mode)}
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                          <div
                            role="group"
                            aria-label={`${info.type} state`}
                            className="flex shrink-0 items-center gap-1"
                          >
                            {MODES.filter(({ mode: option }) => !(isRoot && option === 'inherit')).map(
                              ({ mode: option, label }) => (
                                <button
                                  key={option}
                                  type="button"
                                  aria-pressed={shown === option}
                                  onClick={() => setMode(info.type, option)}
                                  className={cn(
                                    'rounded border px-2 py-0.5 text-[10px] font-semibold uppercase',
                                    shown === option
                                      ? MODE_STYLE[option]
                                      : 'border-border bg-bg-panel text-text-faint hover:text-text',
                                  )}
                                >
                                  {label}
                                </button>
                              ),
                            )}
                          </div>
                          {onOpenRule && (
                            <button
                              type="button"
                              onClick={() => onOpenRule(info.type)}
                              title="Open this type's rule (severity, cooldown, routing, scope)"
                              aria-label={`Open the rule for ${info.type}`}
                              className="rounded border border-border bg-bg-panel px-2 py-0.5 text-[10px] font-semibold uppercase text-accent hover:border-accent"
                            >
                              Rule
                            </button>
                          )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            );
          })
        )}
      </div>

      <ConfirmDialog
        open={pending?.kind === 'family-off'}
        onOpenChange={(next) => !next && setPending(null)}
        title={pending?.kind === 'family-off' ? `Turn off ${pending.family} everywhere?` : ''}
        description={
          pending?.kind === 'family-off'
            ? `This turns off ${pending.types.length} alert type(s) in the DEFAULT profile — every device without a site or device profile stops alerting on them. Nothing is saved until you save the matrix.`
            : ''
        }
        confirmLabel="Turn off"
        destructive
        onConfirm={() => {
          if (pending?.kind === 'family-off') {
            const familyTypes = pending.types;
            setMatrix((current) => setFamilyMode(current, familyTypes, 'off'));
          }
          setPending(null);
        }}
      />

      <ConfirmDialog
        open={pending?.kind === 'save'}
        onOpenChange={(next) => !next && setPending(null)}
        title="Change Default alerting?"
        description={
          pending?.kind === 'save'
            ? `Saving turns ${pending.offs} alert type(s) OFF in the DEFAULT profile — the whole fleet inherits that unless a site or device profile overrides it.`
            : ''
        }
        confirmLabel="Save matrix"
        destructive
        pending={saving}
        onConfirm={() => {
          setPending(null);
          void save();
        }}
      />

      <ConfirmDialog
        open={pending?.kind === 'discard'}
        onOpenChange={(next) => !next && setPending(null)}
        title="Discard unsaved toggle changes?"
        description={`${dirty} toggle change${dirty === 1 ? ' has' : 's have'} not been saved.`}
        confirmLabel="Discard changes"
        destructive
        onConfirm={() => {
          setPending(null);
          onOpenChange(false);
        }}
      />
    </SlideOverDrawer>
  );
}
