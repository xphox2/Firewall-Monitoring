import { useCallback, useEffect, useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Check, Loader2, TriangleAlert, X } from 'lucide-react';
import { ApiError, apiFetch } from '@/lib/api';
import { cn } from '@/lib/utils';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { useToast } from '@/components/ui/toast';
import {
  PSK_MASK,
  buildIntent,
  changeCustomCrypto,
  duplicateTunnelPartners,
  findingScope,
  isAeadCipher,
  identityError,
  normalisePreview,
  pathKey,
  pruneDisabledPaths,
  restoreCrypto,
  type CapabilitiesResponse,
  type CustomControl,
  type EndForm,
  type Finding,
  type IntentForm,
  type IpsecHints,
  type IpsecTunnelEndpoints,
  type PreviewResponse,
  type PreviewResponseWire,
  type ProfileName,
} from '@/lib/ipsec';
import {
  anchorFindings,
  capabilitySummary,
  designBadge,
  fallbackHints,
  groupLanes,
  laneFlagFor,
  laneFlags,
  linkNode,
  linkSpanLabel,
  pathsBadge,
  phaseBadgeLabel,
  toggleLaneGroup,
  trafficMatrix,
} from '@/lib/ipsec-wizard';
import { FieldFindings, IpsecEndForm, type WizardDevice } from './ipsec-end-form';
import { IpsecLinkDiagram } from './ipsec-link-diagram';
import { Input, Select } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { useRouteGate } from '@/lib/role-gate';

export type { WizardDevice };

type Phase = 'design' | 'paths' | 'verify';

export interface IpsecWizardProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The tunnel being edited. Null means "create". */
  tunnelId?: number | null;
  /** The devices to pick the two ends from. */
  devices: WizardDevice[];
  /**
   * The tunnels that already exist, so a second tunnel between the same two
   * devices can be flagged as a possible duplicate. It is a WARNING, never a
   * block: a second tunnel between the same pair is legitimate.
   */
  existingTunnels?: IpsecTunnelEndpoints[];
  onSaved?: () => void;
}

const EMPTY_END: EndForm = {
  deviceId: 0,
  vendor: '',
  peerIp: '',
  dynamic: false,
  egressIface: '',
  lanIfaces: [],
  localId: { type: 'fqdn', value: '' },
  protectedSubnets: [],
  gateway: '',
};

function emptyForm(): IntentForm {
  return {
    mode: 'route-based',
    profile: 'modern',
    custom: {
      ike_version: 'ikev2',
      ike: { enc: '', integ: '', prf: '', dh: '' },
      esp: { enc: '', integ: '', pfs: '' },
    },
    profiles: [],
    psk: '',
    ends: [{ ...EMPTY_END }, { ...EMPTY_END }],
    disabledPaths: {},
  };
}

export function IpsecWizard({
  open,
  onOpenChange,
  tunnelId,
  devices,
  existingTunnels,
  onSaved,
}: IpsecWizardProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // The preview and the save carry PSK material: admin-only on the server.
  const ipsecGate = useRouteGate('POST', '/admin/api/ipsec/tunnels');

  const [phase, setPhase] = useState<Phase>('design');
  const [form, setForm] = useState<IntentForm>(emptyForm);
  const [caps, setCaps] = useState<CapabilitiesResponse | null>(null);
  // The vendor pair `caps` was answered for. After a device switch the old
  // answer stays on screen until the new one arrives, and its per-end facts
  // (does this vendor name an inside interface?) describe the PREVIOUS vendor.
  const [capsPair, setCapsPair] = useState('');
  const [hints, setHints] = useState<Record<number, IpsecHints>>({});
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  // The exact intent the preview was rendered for. Save is offered only while
  // the form still produces THIS intent: the tabs are free, and an edit made
  // after a clean preview was once saved on the strength of the old one.
  const [previewedIntent, setPreviewedIntent] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isEdit = Boolean(tunnelId);

  // --- load an existing tunnel -------------------------------------------------
  useEffect(() => {
    if (!open) return;
    setError(null);
    setPreview(null);
    setPreviewedIntent(null);
    setPhase('design');
    // The whole form state is reset, not just the phase: the previous
    // session's profile, capabilities and hints would otherwise leak into
    // the next tunnel - and a stale profile is what silently rewrote a
    // Custom tunnel's crypto.
    setForm(emptyForm());
    setCaps(null);
    setHints({});
    if (!tunnelId) return;
    let cancelled = false;
    setLoading(true);
    apiFetch<{
      intent?: {
        enabled: boolean;
        ike_version: string;
        mode: string;
        ike: { enc: string; integ: string; prf: string; dh: string };
        esp: { enc: string; integ: string; pfs: string };
        ike_lifetime_secs: number;
        dpd: { delay_secs: number; timeout_secs: number };
        psk?: string;
        disabled_paths?: string[];
        ends: Array<{
          device_id: number;
          vendor: string;
          peer_ip: string;
          egress_iface: string;
          gateway: string;
          lan_iface?: string;
          lan_ifaces?: string[] | null;
          local_id: { type: string; value: string };
          dynamic: boolean;
          protected_subnets: string[];
          child_lifetime_secs: number;
          mss_clamp: number;
        }>;
      };
      status?: string;
      last_error?: string;
    }>(`/admin/api/ipsec/tunnels/${tunnelId}`)
      .then((res) => {
        if (cancelled) return;
        const intent = res.intent;
        if (!intent) {
          setError('The tunnel could not be read.');
          return;
        }
        setForm((prev) => {
          const next: IntentForm = {
            ...prev,
            mode: intent.mode,
            custom: {
              ike_version: intent.ike_version,
              ike: { ...intent.ike },
              esp: { ...intent.esp },
            },
            // The mask means "unchanged" on an edit, and the server folds the
            // stored key back in.
            psk: intent.psk === PSK_MASK ? PSK_MASK : (intent.psk ?? ''),
            disabledPaths: Object.fromEntries(
              (intent.disabled_paths ?? []).map((p) => [p, true]),
            ),
            ends: intent.ends.map((e) => ({
              deviceId: e.device_id,
              vendor: e.vendor,
              peerIp: e.peer_ip,
              dynamic: e.dynamic,
              egressIface: e.egress_iface,
              gateway: e.gateway,
              // A tunnel stored before the list existed carries only the
              // singular field. Reading it as "no inside interface" would
              // drop the stored port from the next save.
              lanIfaces:
                (e.lan_ifaces ?? []).length > 0
                  ? (e.lan_ifaces ?? [])
                  : e.lan_iface
                    ? [e.lan_iface]
                    : [],
              localId: { type: e.local_id?.type ?? 'fqdn', value: e.local_id?.value ?? '' },
              protectedSubnets: e.protected_subnets ?? [],
            })) as [EndForm, EndForm],
          };
          return next;
        });
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'The tunnel could not be read.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, tunnelId]);

  // --- the vendors the server can actually provision ---------------------------
  //
  // The capabilities endpoint is the authority: a vendor with no provisioning
  // driver answers 400 ("Unknown or unsupported vendor"), so the console asks
  // it once per vendor the fleet has and drops the ones it refuses. The answer
  // is cached per vendor set, so reopening the wizard does not ask again. A
  // vendor whose probe fails for any OTHER reason (the network, a 5xx) is NOT
  // dropped - the endpoint did not answer, so it did not say no.
  const fleetVendors = useMemo(() => {
    const seen = new Set<string>();
    for (const device of devices) {
      const vendor = (device.vendor ?? '').trim();
      if (vendor) seen.add(vendor);
    }
    return Array.from(seen).sort();
  }, [devices]);

  const { data: unsupportedVendors } = useQuery({
    queryKey: ['ipsec-unsupported-vendors', fleetVendors.join(',')],
    queryFn: async () => {
      const refused = await Promise.all(
        fleetVendors.map(async (vendor) => {
          try {
            await apiFetch(
              `/admin/api/ipsec/capabilities?a=${encodeURIComponent(vendor)}&b=${encodeURIComponent(vendor)}`,
            );
            return false;
          } catch (err) {
            return err instanceof ApiError && err.status === 400;
          }
        }),
      );
      return fleetVendors.filter((_, i) => refused[i]);
    },
    enabled: open && fleetVendors.length > 0,
    staleTime: 5 * 60_000,
  });

  // Only ACTIVE devices of a supported vendor can be picked. A retired device
  // is not a valid endpoint, and a vendor with no driver can never be
  // provisioned. A device with NO vendor has no driver either (the legacy
  // console reads it as "generic"), so it needs no probe to be left out.
  const eligibleDevices = useMemo(() => {
    const unsupported = new Set(unsupportedVendors ?? []);
    return devices.filter((device) => {
      const vendor = (device.vendor ?? '').trim();
      return !device.retired_at && vendor !== '' && !unsupported.has(vendor);
    });
  }, [devices, unsupportedVendors]);

  // A stored tunnel may bind a device that is now retired; it has to stay
  // selectable so the edit form can show it.
  const selectableDevices = useMemo(() => {
    const out = [...eligibleDevices];
    for (const end of form.ends) {
      const device = devices.find((candidate) => candidate.id === end.deviceId);
      if (device && !out.some((candidate) => candidate.id === device.id)) out.push(device);
    }
    return out;
  }, [eligibleDevices, devices, form.ends]);

  // --- the devices' hints ------------------------------------------------------
  const loadHints = useCallback(
    async (deviceId: number) => {
      if (!deviceId) return;
      try {
        const res = await apiFetch<IpsecHints | null>(`/admin/api/devices/${deviceId}/ipsec-hints`);
        setHints((prev) => ({
          ...prev,
          [deviceId]: {
            ...(res ?? {}),
            interfaces: res?.interfaces ?? [],
            lan_subnets: res?.lan_subnets ?? [],
          },
        }));
      } catch {
        // The hints could not be read. Degrade rather than leave the end
        // blank: the device's management address stays on offer as the peer
        // IP, and every interface field stays hand-editable.
        const managementIp = devices.find((d) => d.id === deviceId)?.ip_address;
        setHints((prev) => ({ ...prev, [deviceId]: fallbackHints(managementIp) }));
      }
    },
    [devices],
  );

  useEffect(() => {
    if (!open) return;
    for (const end of form.ends) {
      if (end.deviceId && !hints[end.deviceId]) void loadHints(end.deviceId);
    }
  }, [open, form.ends, hints, loadHints]);

  // --- the vendors' capabilities ------------------------------------------------
  const vendorA = form.ends[0].vendor;
  const vendorB = form.ends[1].vendor;

  useEffect(() => {
    if (!open || !vendorA || !vendorB) {
      setCaps(null);
      return;
    }
    let cancelled = false;
    apiFetch<CapabilitiesResponse>(
      `/admin/api/ipsec/capabilities?a=${encodeURIComponent(vendorA)}&b=${encodeURIComponent(vendorB)}`,
    )
      .then((res) => {
        if (cancelled) return;
        setCaps(res);
        setCapsPair(`${vendorA}|${vendorB}`);
        setForm((prev) => {
          const modes = res.allowed?.modes ?? [];
          const next = { ...prev, profiles: res.profiles ?? prev.profiles };
          if (modes.length > 0 && !modes.includes(next.mode)) {
            // The mode comes from the vendors' INTERSECTION. OPNsense is
            // policy-based only, so a hardcoded default would be wrong for
            // every OPNsense pair.
            next.mode = modes[0];
          }
          // Restore the profile the stored intent came from - INCLUDING the
          // Custom case. The intent stores the RESOLVED crypto, not the
          // profile's name, so the form has to infer it. Leaving the profile
          // alone would show "Modern" for a Custom tunnel and silently
          // rewrite its crypto on save.
          //
          // EDIT ONLY. On create there is no stored crypto to infer from -
          // the form's custom crypto is an empty placeholder, which matches
          // no preset, so running the inference there would flip the default
          // profile to "Custom" with empty selectors, and the operator never
          // touched the dropdown.
          if (isEdit && next.profiles.length > 0) {
            const restored = restoreCrypto(
              {
                ike: prev.custom.ike,
                esp: prev.custom.esp,
                ike_version: prev.custom.ike_version,
              },
              next.profiles,
            );
            next.profile = restored.profile;
          }
          return next;
        });
      })
      .catch((err) => {
        if (!cancelled) {
          setCaps(null);
          setError(
            err instanceof Error ? err.message : 'The vendor capabilities could not be read.',
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, vendorA, vendorB]);

  const setEnd = (index: 0 | 1, next: EndForm) => {
    setForm((prev) => {
      const ends = [...prev.ends] as [EndForm, EndForm];
      ends[index] = next;
      const disabled = pruneDisabledPaths(prev.disabledPaths, ends);
      return { ...prev, ends, disabledPaths: disabled };
    });
  };

  // --- the inside interface -----------------------------------------------------
  //
  // Only a vendor whose rules NAME an inside interface is asked for one.
  // While the capabilities are unknown the field stays: a value the operator
  // may have to supply must not be hidden on a guess.
  // An answer for another vendor pair counts as unknown: hiding the picker on
  // it would skip the inside-port defaults of a device that needs them.
  // The pair is read from the PICKED devices, not from the form: right after
  // a pick the form still carries the previous device's vendor for one
  // render, and an end form that saw the old vendor's "no inside interface"
  // then would skip the new device's inside-port defaults.
  const pickedVendor = (index: 0 | 1) =>
    devices.find((d) => d.id === form.ends[index].deviceId)?.vendor ?? form.ends[index].vendor;
  const capsCurrent =
    capsPair === `${vendorA}|${vendorB}` &&
    capsPair === `${pickedVendor(0)}|${pickedVendor(1)}`;
  const usesLan: [boolean, boolean] = [
    !capsCurrent || caps?.a?.uses_lan_iface !== false,
    !capsCurrent || caps?.b?.uses_lan_iface !== false,
  ];
  // A hidden field must not keep riding the payload: a leftover name can
  // raise a blocking finding against a field the operator can no longer see.
  useEffect(() => {
    setForm((prev) => {
      const clearA = !usesLan[0] && prev.ends[0].lanIfaces.length > 0;
      const clearB = !usesLan[1] && prev.ends[1].lanIfaces.length > 0;
      if (!clearA && !clearB) return prev;
      const ends = [...prev.ends] as [EndForm, EndForm];
      if (clearA) ends[0] = { ...ends[0], lanIfaces: [] };
      if (clearB) ends[1] = { ...ends[1], lanIfaces: [] };
      return { ...prev, ends };
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [usesLan[0], usesLan[1], form.ends[0].lanIfaces.length, form.ends[1].lanIfaces.length]);

  // --- the paths phase ----------------------------------------------------------
  //
  // What the two devices will hold. The Paths screen and the Verify table
  // are both drawn from this one model, so they cannot disagree. The keys
  // are CANONICAL, or absent: the server compares a stored key exactly
  // against its own canonical form, so a raw key would leave the path
  // ENABLED even though the operator turned it off - a silent fail-open the
  // server only warns about.
  const aNets = form.ends[0].protectedSubnets;
  const bNets = form.ends[1].protectedSubnets;
  const matrix = useMemo(
    () => trafficMatrix(aNets, bNets, form.mode, form.disabledPaths),
    [aNets, bNets, form.mode, form.disabledPaths],
  );
  const laneGroups = useMemo(() => groupLanes(matrix.lanes), [matrix]);
  const storedDisabled = Object.values(form.disabledPaths).filter(Boolean).length;

  // The paths whose key cannot be canonicalised. A path the server cannot
  // match would stay enabled even if it were "disabled", so the toggle is not
  // offered for them - and the operator is told.
  const uncanonicalisable = useMemo(() => {
    let count = 0;
    for (const aNet of form.ends[0].protectedSubnets) {
      for (const bNet of form.ends[1].protectedSubnets) {
        if (!pathKey(aNet, bNet)) count += 1;
      }
    }
    return count;
  }, [form.ends]);

  const togglePath = (key: string) => {
    setForm((prev) => ({
      ...prev,
      disabledPaths: { ...prev.disabledPaths, [key]: !prev.disabledPaths[key] },
    }));
  };

  // One click for a whole site-A network instead of one per path.
  const toggleGroup = (aNet: string) => {
    setForm((prev) => {
      const lanes = trafficMatrix(
        prev.ends[0].protectedSubnets,
        prev.ends[1].protectedSubnets,
        prev.mode,
        prev.disabledPaths,
      ).lanes.filter((lane) => lane.a === aNet);
      return { ...prev, disabledPaths: toggleLaneGroup(prev.disabledPaths, lanes) };
    });
  };

  // --- the preview --------------------------------------------------------------
  const runPreview = async () => {
    setPreviewing(true);
    setError(null);
    try {
      const body = buildIntent(form);
      const res = await apiFetch<PreviewResponseWire>('/admin/api/ipsec/preview', {
        method: 'POST',
        body,
      });
      setPreview(normalisePreview(res));
      setPreviewedIntent(JSON.stringify(body));
      setPhase('verify');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The preview failed.');
    } finally {
      setPreviewing(false);
    }
  };

  const blocking = (preview?.validation ?? []).filter((f) => f.severity === 'block');
  const builtIntent = useMemo(() => buildIntent(form), [form]);
  const currentIntent = useMemo(() => JSON.stringify(builtIntent), [builtIntent]);
  const previewIsCurrent = preview !== null && previewedIntent === currentIntent;

  // The findings of the CURRENT preview, placed where they apply: on the
  // field they are about (the classic wizard's anchors), on the end or the
  // tunnel card when they belong to no one field, and on the path whose
  // subnet they name. A preview of an earlier design says nothing about this
  // one, so it places nothing.
  const liveFindings = useMemo(
    () => (previewIsCurrent ? (preview?.validation ?? []) : []),
    [previewIsCurrent, preview],
  );
  const anchored = useMemo(() => anchorFindings(liveFindings), [liveFindings]);
  const flags = useMemo(() => laneFlags(liveFindings), [liveFindings]);
  // Each tab says whether what it holds blocks (red) or only warns (amber).
  // Route-based draws no per-path rows, so Paths gets no badge there.
  const designMark = designBadge(liveFindings);
  const pathsMark = pathsBadge(matrix, flags);

  const deviceNameOf = (index: 0 | 1) =>
    devices.find((d) => d.id === form.ends[index].deviceId)?.name ?? `End ${index === 0 ? 'A' : 'B'}`;
  const bothPicked = form.ends[0].deviceId > 0 && form.ends[1].deviceId > 0;
  const capabilityNote = capabilitySummary(caps?.allowed);

  // --- the Custom crypto --------------------------------------------------------
  const changeCustom = (control: CustomControl, value: string | boolean) =>
    setForm((p) => ({ ...p, custom: changeCustomCrypto(p.custom, control, value) }));

  const customSelect = (
    label: string,
    control: Exclude<CustomControl, 'pfs'>,
    value: string,
    options: string[],
    placeholder: string | null,
  ) => (
    <label className="block">
      <span className="mb-1 block text-[11px] font-medium text-text-dim">{label}</span>
      <Select
        className="bg-bg-card px-2.5 py-1.5"
        value={value}
        onChange={(e) => changeCustom(control, e.target.value)}
      >
        {placeholder !== null ? <option value="">{placeholder}</option> : null}
        {options.map((v) => (
          <option key={v} value={v}>
            {v}
          </option>
        ))}
      </Select>
    </label>
  );

  // --- save ---------------------------------------------------------------------
  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const body = buildIntent(form);
      if (tunnelId) {
        await apiFetch(`/admin/api/ipsec/tunnels/${tunnelId}`, { method: 'PUT', body });
      } else {
        await apiFetch('/admin/api/ipsec/tunnels', { method: 'POST', body });
      }
      toast({
        title: tunnelId ? 'Tunnel updated' : 'Tunnel created',
        variant: 'success',
      });
      queryClient.invalidateQueries({ queryKey: ['ipsec-tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['vpn-map-data'] });
      onOpenChange(false);
      onSaved?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The tunnel could not be saved.');
    } finally {
      setSaving(false);
    }
  };

  const identityErrors = form.ends.map((e) => identityError(e.localId));
  const canPreview =
    form.ends[0].deviceId > 0 &&
    form.ends[1].deviceId > 0 &&
    form.ends[0].deviceId !== form.ends[1].deviceId &&
    !identityErrors.some(Boolean);

  // The tunnels that already join the same two devices. A WARNING, never a
  // block: a second tunnel between the same pair is legitimate.
  const duplicatePartners = useMemo(
    () =>
      duplicateTunnelPartners(
        existingTunnels,
        form.ends[0].deviceId,
        form.ends[1].deviceId,
        tunnelId,
      ),
    [existingTunnels, form.ends[0].deviceId, form.ends[1].deviceId, tunnelId],
  );

  const findingTone = (f: Finding) =>
    f.severity === 'block'
      ? 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text'
      : 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text';

  const findingLabel = (f: Finding) => {
    const scope = findingScope(f);
    return scope === 'tunnel' ? 'Tunnel' : `End ${scope}`;
  };

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={isEdit ? 'Edit tunnel' : 'New IPSec tunnel'}
      subtitle="The name, the VTI subnet and the inner IPs are assigned by the server."
      size="2xl"
      tabs={[
        {
          id: 'design',
          label: '1 · Design',
          badge: designMark?.count,
          badgeTone: designMark?.tone,
          badgeLabel: designMark ? phaseBadgeLabel(designMark, 'finding') : undefined,
        },
        {
          id: 'paths',
          label: '2 · Paths',
          badge: pathsMark?.count,
          badgeTone: pathsMark?.tone,
          badgeLabel: pathsMark ? phaseBadgeLabel(pathsMark, 'flagged path') : undefined,
        },
        { id: 'verify', label: '3 · Verify' },
      ]}
      activeTab={phase}
      onTabChange={(id) => setPhase(id as Phase)}
      footer={
        <>
          <Button  variant="secondary"
            type="button"
            onClick={() => onOpenChange(false)}
            
          >
            Cancel
          </Button>
          {phase === 'design' ? (
            <button
              type="button"
              onClick={() => setPhase('paths')}
              disabled={!canPreview}
              className="rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text disabled:opacity-50"
            >
              Next: Paths
            </button>
          ) : null}
          {phase !== 'verify' || !previewIsCurrent ? (
            <button
              type="button"
              onClick={runPreview}
              disabled={!canPreview || previewing || !ipsecGate.allowed}
              title={ipsecGate.reason}
              className="rounded-md border border-accent/40 bg-accent/10 px-3 py-1.5 text-xs font-semibold text-accent-text disabled:opacity-50"
            >
              {previewing ? 'Rendering…' : 'Preview the config'}
            </button>
          ) : null}
          {phase === 'verify' ? (
            <Button
              type="button"
              onClick={save}
              // A CURRENT preview is required: without one there are no
              // findings, so nothing would stand between an invalid intent
              // and the database - and a preview of an earlier design says
              // nothing about this one.
              disabled={saving || !previewIsCurrent || blocking.length > 0 || !ipsecGate.allowed}
              title={ipsecGate.reason}
            >
              {saving ? 'Saving…' : isEdit ? 'Save changes' : 'Create tunnel'}
            </Button>
          ) : null}
        </>
      }
    >
      {loading ? (
        <div className="flex items-center gap-2 text-xs text-text-dim">
          <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
          Loading the tunnel…
        </div>
      ) : null}

      {error ? (
        <div
          role="alert"
          className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          {error}
        </div>
      ) : null}

      {/* What is being designed, at a glance, on every phase. */}
      {bothPicked ? (
        <p className="font-mono text-[11px] text-text-dim">
          {deviceNameOf(0)} ↔ {deviceNameOf(1)} · {form.mode}
          {matrix.lanes.length > 0
            ? matrix.routed
              ? ` · ${matrix.lanes.length} network pair${matrix.lanes.length === 1 ? '' : 's'} by route · 1 child SA (phase 2)`
              : ` · ${matrix.childCount} of ${matrix.lanes.length} path${matrix.lanes.length === 1 ? '' : 's'} carried · ${matrix.childCount} child SA${matrix.childCount === 1 ? '' : 's'} (phase 2)`
            : ''}
        </p>
      ) : null}

      {phase === 'design' && (
        <div className="space-y-4">
          {capabilityNote ? (
            <p className="text-[11px] text-text-faint">Both ends support: {capabilityNote}</p>
          ) : null}
          {duplicatePartners.length > 0 ? (
            <p className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
              These two already have {duplicatePartners.length} tunnel
              {duplicatePartners.length === 1 ? '' : 's'}:{' '}
              {duplicatePartners
                .map((tunnel) => tunnel.name || `#${tunnel.id}`)
                .join(', ')}
              . A second one is allowed, but check this is not a duplicate.
            </p>
          ) : null}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <IpsecEndForm
              label="A"
              value={form.ends[0]}
              onChange={(next) => setEnd(0, next)}
              devices={selectableDevices}
              hints={hints[form.ends[0].deviceId]}
              idTypes={caps?.allowed?.id_types ?? []}
              otherDeviceId={form.ends[1].deviceId || null}
              usesLanIface={usesLan[0]}
              findings={anchored.ends[0]}
            />
            <IpsecEndForm
              label="B"
              value={form.ends[1]}
              onChange={(next) => setEnd(1, next)}
              devices={selectableDevices}
              hints={hints[form.ends[1].deviceId]}
              idTypes={caps?.allowed?.id_types ?? []}
              otherDeviceId={form.ends[0].deviceId || null}
              usesLanIface={usesLan[1]}
              findings={anchored.ends[1]}
            />
          </div>

          <div className="rounded-lg border border-border bg-bg-panel p-3 space-y-3">
            <h3 className="text-xs font-semibold text-text">Tunnel</h3>
            {/* Tunnel-wide findings that belong to no one field. */}
            {anchored.tunnel.length > 0 ? (
              <ul className="space-y-1">
                {anchored.tunnel.map((f, i) => (
                  <li
                    key={`${f.code}-${i}`}
                    className={cn('rounded border px-2 py-1 text-[10px]', findingTone(f))}
                  >
                    <span className="font-semibold">{f.code}</span> — {f.message}
                  </li>
                ))}
              </ul>
            ) : null}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">Mode</span>
                <Select  className="bg-bg-card px-2.5 py-1.5"
                  value={form.mode}
                  onChange={(e) => setForm((p) => ({ ...p, mode: e.target.value }))}
                  aria-label="Tunnel mode"
                  
                >
                  {(caps?.allowed?.modes ?? [form.mode]).map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </Select>
                {caps && (caps.allowed?.modes?.length ?? 0) === 1 ? (
                  <span className="mt-1 block text-[10px] text-text-faint">
                    This vendor pair supports one mode only.
                  </span>
                ) : null}
              </label>

              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-text-dim">
                  Crypto profile
                </span>
                <Select  className="bg-bg-card px-2.5 py-1.5"
                  value={form.profile}
                  onChange={(e) =>
                    setForm((p) => ({ ...p, profile: e.target.value as ProfileName }))
                  }
                  aria-label="Crypto profile"
                  
                >
                  {form.profiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.label}
                    </option>
                  ))}
                  <option value="custom">Custom</option>
                </Select>
              </label>
            </div>

            {form.profile === 'custom' ? (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                {customSelect('IKE version', 'ike_version', form.custom.ike_version, caps?.allowed?.ike_versions ?? ['ikev2'], null)}
                {customSelect('Encryption (IKE + ESP)', 'enc', form.custom.ike.enc, caps?.allowed?.encryption ?? [], 'Select…')}
                {customSelect(
                  'Integrity (IKE + ESP)',
                  'integ',
                  form.custom.ike.integ,
                  isAeadCipher(form.custom.ike.enc) ? [] : caps?.allowed?.integrity ?? [],
                  isAeadCipher(form.custom.ike.enc) ? 'None (AEAD cipher)' : 'Select…',
                )}
                {customSelect('PRF', 'prf', form.custom.ike.prf, caps?.allowed?.prf ?? [], 'Select…')}
                {customSelect('DH group', 'dh', form.custom.ike.dh, caps?.allowed?.dh_groups ?? [], 'Select…')}
                <label className="flex items-center gap-2 self-end pb-1.5 text-[11px] font-medium text-text-dim">
                  <input
                    type="checkbox"
                    checked={form.custom.esp.pfs !== ''}
                    // PFS reuses the DH group, so it needs one first - and a
                    // vendor pair that cannot do PFS does not offer it.
                    disabled={!form.custom.ike.dh || caps?.allowed?.pfs === false}
                    onChange={(e) => changeCustom('pfs', e.target.checked)}
                  />
                  Perfect forward secrecy (ESP uses the DH group)
                </label>
              </div>
            ) : null}

            <label className="block">
              <span className="mb-1 block text-[11px] font-medium text-text-dim">
                Pre-shared key
              </span>
              <Input  mono className="bg-bg-card px-2.5 py-1.5"
                type="password"
                value={form.psk}
                onChange={(e) => setForm((p) => ({ ...p, psk: e.target.value }))}
                placeholder={
                  isEdit
                    ? 'Leave as-is to keep the stored key'
                    : 'Leave blank and the server generates one'
                }
                autoComplete="new-password"
                aria-invalid={anchored.psk.some((f) => f.severity === 'block') ? true : undefined}
                aria-describedby={anchored.psk.length > 0 ? 'ipsec-psk-findings' : undefined}
              />
              {form.psk && form.psk !== PSK_MASK && form.psk.length < 20 ? (
                <span className="mt-1 block text-[10px] text-sig-warn-text">
                  A pre-shared key must be at least 20 characters.
                </span>
              ) : null}
            </label>
            <FieldFindings id="ipsec-psk-findings" findings={anchored.psk} />
          </div>
        </div>
      )}

      {phase === 'paths' && (
        <div className="space-y-3">
          {/* The link itself: who talks to whom, from where, and how. */}
          {bothPicked ? (
            <IpsecLinkDiagram
              a={linkNode(form.ends[0], devices.find((d) => d.id === form.ends[0].deviceId))}
              b={linkNode(form.ends[1], devices.find((d) => d.id === form.ends[1].deviceId))}
              spanLabel={linkSpanLabel(builtIntent.ike_version, form.mode)}
            />
          ) : null}
          {matrix.lanes.length === 0 ? (
            <p className="text-xs text-text-faint">
              Add the networks each site shares (the protected subnets of both ends) to see what
              this tunnel will carry.
            </p>
          ) : matrix.routed ? (
            <>
              {/*
                Route-based negotiates ONE 0.0.0.0/0 child and steers by
                route, so there is no per-path selector to switch off. The
                toggles are shown, disabled, with the reason: a control the
                device cannot honour must not look live.
              */}
              <p className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim">
                Route-based: the devices negotiate a single 0.0.0.0/0 selector and steer with static
                routes, so individual paths cannot be switched off here. {deviceNameOf(0)} installs{' '}
                {matrix.aRoutes.length} route{matrix.aRoutes.length === 1 ? '' : 's'};{' '}
                {deviceNameOf(1)} installs {matrix.bRoutes.length}.
              </p>
              {storedDisabled > 0 ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
                  <span>
                    {storedDisabled} path{storedDisabled === 1 ? ' is' : 's are'} marked as switched
                    off from a policy-based design. A route-based tunnel ignores that, and the
                    server will warn about it.
                  </span>
                  <button
                    type="button"
                    onClick={() => setForm((prev) => ({ ...prev, disabledPaths: {} }))}
                    className="rounded border border-sig-warn/40 px-2 py-1 text-[11px] font-semibold hover:bg-sig-warn/10"
                  >
                    Clear the selection
                  </button>
                </div>
              ) : null}
              <div className="overflow-hidden rounded-lg border border-border">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border bg-bg-panel text-[11px] uppercase tracking-wider text-text-faint">
                      <th scope="col" className="px-3 py-2 font-semibold">{deviceNameOf(0)}</th>
                      <th scope="col" className="px-3 py-2 font-semibold">{deviceNameOf(1)}</th>
                      <th scope="col" className="px-3 py-2 font-semibold">Path</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/70">
                    {matrix.lanes.map((lane) => (
                      <tr key={`${lane.a}|${lane.b}`}>
                        <td className="px-3 py-2 font-mono text-text-dim">{lane.a}</td>
                        <td className="px-3 py-2 font-mono text-text-dim">{lane.b}</td>
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            disabled
                            aria-pressed="true"
                            title="Route-based mode has no per-path selector: the device cannot switch a single path off. Use a policy-based tunnel to carry only some paths."
                            className="inline-flex cursor-not-allowed items-center gap-1 rounded bg-bg-panel px-2 py-0.5 text-[11px] font-semibold uppercase text-text-faint opacity-70"
                          >
                            <Check className="h-3 w-3" />
                            Routed
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <>
              <p className="text-xs text-text-dim">
                Every path between a protected subnet on one side and one on the other is carried
                unless it is switched off here. Each carried path is one child SA (phase 2) on both
                devices.
              </p>
              {uncanonicalisable > 0 ? (
                <p className="text-xs text-sig-warn-text">
                  {uncanonicalisable} path(s) cannot be toggled: their subnet is not IPv4, and a
                  path key the server cannot match would silently stay enabled. Those paths stay
                  carried.
                </p>
              ) : null}
              <div className="space-y-2">
                {laneGroups.map((group) => {
                  const toggleable = group.lanes.some((lane) => lane.key);
                  const pressed =
                    group.on === group.lanes.length ? 'true' : group.on === 0 ? 'false' : 'mixed';
                  return (
                    <div key={group.a} className="overflow-hidden rounded-lg border border-border">
                      <button
                        type="button"
                        onClick={() => toggleGroup(group.a)}
                        disabled={!toggleable}
                        aria-pressed={pressed}
                        title="Switch every path from this network on or off"
                        className="flex w-full items-center justify-between gap-2 border-b border-border bg-bg-panel px-3 py-2 text-left text-xs font-semibold text-text hover:bg-bg-hover disabled:cursor-not-allowed"
                      >
                        <span className="font-mono">{group.a}</span>
                        <span className="text-[11px] font-normal text-text-dim">
                          on {group.on} of {group.lanes.length}
                        </span>
                      </button>
                      <ul className="divide-y divide-border/70">
                        {group.lanes.map((lane) => {
                          const flag = laneFlagFor(flags, lane);
                          return (
                            <li
                              key={`${lane.a}|${lane.b}`}
                              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                            >
                              <span className="font-mono text-xs text-text-dim">
                                {lane.a} <span className="text-text-faint">↔</span> {lane.b}
                                {flag ? (
                                  <span
                                    className={cn(
                                      'ml-2 font-sans text-[10px]',
                                      flag.severity === 'block'
                                        ? 'text-sig-crit-text'
                                        : 'text-sig-warn-text',
                                    )}
                                  >
                                    {flag.message}
                                  </span>
                                ) : null}
                              </span>
                              <button
                                type="button"
                                onClick={() => togglePath(lane.key)}
                                disabled={!lane.key}
                                aria-pressed={lane.enabled}
                                aria-label={`${lane.a} to ${lane.b}: ${lane.enabled ? 'carried' : 'not carried'}`}
                                title={
                                  !lane.key
                                    ? 'This path cannot be switched off: its subnet is not IPv4.'
                                    : lane.enabled
                                      ? 'Carried — click to stop carrying it'
                                      : 'Not carried — click to carry it'
                                }
                                className={cn(
                                  'inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold uppercase disabled:cursor-not-allowed disabled:opacity-60',
                                  lane.enabled
                                    ? 'bg-sig-ok/15 text-sig-ok-text'
                                    : 'bg-sig-crit/15 text-sig-crit-text',
                                )}
                              >
                                {lane.enabled ? <Check className="h-3 w-3" /> : <X className="h-3 w-3" />}
                                {lane.enabled ? 'Enabled' : 'Disabled'}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}

      {phase === 'verify' && (
        <div className="space-y-4">
          {preview && !previewIsCurrent ? (
            <p role="status" className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-xs text-sig-warn-text">
              The design changed after this preview. Preview it again before saving — the
              findings below describe the earlier design.
            </p>
          ) : null}
          {!preview ? (
            <p className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim">
              No preview yet — run one to see what each side will receive and what
              the server makes of it.
            </p>
          ) : preview.validation.length > 0 ? (
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-text">Findings</h3>
              <ul className="space-y-1.5">
                {preview.validation.map((f, i) => (
                  <li
                    key={`${f.code}-${i}`}
                    className={cn('rounded-lg border px-3 py-2 text-[11px]', findingTone(f))}
                  >
                    <div className="flex items-center gap-1.5 font-semibold">
                      <TriangleAlert className="h-3.5 w-3.5 shrink-0" />
                      {findingLabel(f)} · {f.code}
                    </div>
                    <div className="mt-0.5">{f.message}</div>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-xs text-sig-ok-text">No findings — the configuration validates.</p>
          )}

          {preview?.psk_autogen ? (
            <p className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
              No pre-shared key was entered, so the server generates one when the
              tunnel is saved.
            </p>
          ) : null}

          {preview?.provisional ? (
            <p className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
              The name, the VTI subnet and the inner IPs are placeholders until the
              tunnel is saved.
            </p>
          ) : null}

          {/*
            What the devices will hold, stated before anything is saved: which
            network pairs are carried, which are switched off, and how many
            child SAs that makes. It is the Paths screen's own model.
          */}
          {bothPicked ? (
            <div className="space-y-1.5">
              <h3 className="text-xs font-semibold text-text">What this tunnel carries</h3>
              {matrix.lanes.length === 0 ? (
                <p className="text-[11px] text-text-faint">
                  Both sites need at least one network before this tunnel carries anything.
                </p>
              ) : (
                <>
                  <div className="overflow-hidden rounded-lg border border-border">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-border bg-bg-panel text-[11px] uppercase tracking-wider text-text-faint">
                          <th scope="col" className="px-3 py-1.5 font-semibold">{deviceNameOf(0)}</th>
                          <th scope="col" className="px-3 py-1.5 font-semibold">{deviceNameOf(1)}</th>
                          <th scope="col" className="px-3 py-1.5 font-semibold">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/70">
                        {matrix.lanes.map((lane) => {
                          const flag = matrix.routed ? null : laneFlagFor(flags, lane);
                          return (
                            <tr key={`${lane.a}|${lane.b}`}>
                              <td className="px-3 py-1.5 font-mono text-text-dim">{lane.a}</td>
                              <td className="px-3 py-1.5 font-mono text-text-dim">{lane.b}</td>
                              <td
                                className={cn(
                                  'px-3 py-1.5 text-[11px] font-semibold',
                                  !lane.enabled
                                    ? 'text-sig-crit-text'
                                    : flag
                                      ? 'text-sig-warn-text'
                                      : 'text-sig-ok-text',
                                )}
                              >
                                {!lane.enabled
                                  ? 'not carried'
                                  : flag
                                    ? '⚠ see Paths'
                                    : matrix.routed
                                      ? 'carried (by route)'
                                      : 'carried'}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  <p className="text-[11px] text-text-dim">
                    {matrix.routed
                      ? 'Route-based: one 0.0.0.0/0 child SA carries everything; the networks above are steered by static routes.'
                      : `${matrix.childCount} child SA${matrix.childCount === 1 ? '' : 's'} (phase 2) will exist on each device.`}
                  </p>
                  {matrix.routed ? (
                    <p className="font-mono text-[11px] text-text-faint">
                      {deviceNameOf(0)} routes: {matrix.aRoutes.join(', ') || '—'} · {deviceNameOf(1)}{' '}
                      routes: {matrix.bRoutes.join(', ') || '—'}
                    </p>
                  ) : null}
                </>
              )}
            </div>
          ) : null}

          {preview && preview.ends.length === 0 ? (
            <p className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
              Nothing is rendered while a blocking finding stands — fix the
              findings above and preview again.
            </p>
          ) : null}

          {preview?.ends.map((end) => (
            <div key={end.end} className="rounded-lg border border-border bg-bg-panel p-3">
              <div className="mb-1.5 flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-text">
                  End {end.end === 0 ? 'A' : 'B'}
                </span>
                <span className="font-mono text-[10px] text-text-faint">{end.vendor}</span>
                <span className="text-[10px] text-text-faint">
                  {end.steps} apply step{end.steps === 1 ? '' : 's'}
                </span>
              </div>
              {end.auto_objects.length > 0 ? (
                <p className="mb-1.5 text-[10px] text-text-faint">
                  Auto-injected objects: {end.auto_objects.join(', ')}
                </p>
              ) : null}
              <pre className="max-h-64 overflow-auto rounded bg-bg-card p-2 font-mono text-[10px] text-text-dim">
                {end.preview}
              </pre>
            </div>
          ))}

          <button
            type="button"
            onClick={runPreview}
            disabled={previewing || !ipsecGate.allowed}
            title={ipsecGate.reason}
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text disabled:opacity-50"
          >
            {previewing ? 'Rendering…' : 'Preview again'}
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
    </SlideOverDrawer>
  );
}
