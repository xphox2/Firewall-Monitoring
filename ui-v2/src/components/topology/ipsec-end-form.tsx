import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { cn } from '@/lib/utils';
import {
  IDENTITY_MAX_LENGTH,
  ID_TYPES,
  defaultIdentity,
  identityError,
  switchEndDevice,
  type EndForm,
  type Finding,
  type IpsecHints,
  type LocalId,
} from '@/lib/ipsec';
import {
  CUSTOM_CHOICE,
  addressOptions,
  autoTickLan,
  egressPeerAddress,
  ifaceDetail,
  isPrivateIPv4,
  sanitizeFqdnIdentity,
  selectChoice,
  type EndFindings,
  type EndSlot,
} from '@/lib/ipsec-wizard';
import { Input, Select, Textarea } from '@/components/ui/input';
import { retiredSuffix } from '@/lib/device-label';

export interface WizardDevice {
  id: number;
  name: string;
  vendor?: string;
  ip_address?: string;
  uuid?: string;
  retired_at?: string | null;
}

export interface IpsecEndFormProps {
  label: 'A' | 'B';
  value: EndForm;
  onChange: (next: EndForm) => void;
  devices: WizardDevice[];
  /** The hints for the selected device, once they have loaded. */
  hints?: IpsecHints | null;
  /** The identity types the vendor pair supports. */
  idTypes: string[];
  /** The other end's device, so the two cannot be the same device. */
  otherDeviceId: number | null;
  /**
   * Whether this end's vendor names an inside interface in the rules it
   * writes. OPNsense's pass rules are floating and subnet-scoped, so asking
   * for one there requests a value nothing reads. Defaults to true: while the
   * capabilities are unknown a field the operator may have to fill in must
   * not be hidden.
   */
  usesLanIface?: boolean;
  /**
   * The current preview's findings about THIS end: each on the field it is
   * about, and the rest on the end itself.
   */
  findings?: EndFindings;
}

/**
 * The findings shown under one field (the classic wizard's anchors): red for
 * a blocking one, amber for a warning.
 */
export function FieldFindings({ id, findings }: { id?: string; findings?: Finding[] }) {
  if (!findings || findings.length === 0) return null;
  return (
    <ul id={id} className="mt-1 space-y-0.5">
      {findings.map((finding, index) => (
        <li
          key={`${finding.code}-${index}`}
          className={cn(
            'text-[10px]',
            finding.severity === 'block' ? 'text-sig-crit-text' : 'text-sig-warn-text',
          )}
        >
          {finding.severity === 'block' ? '✕ ' : '⚠ '}
          {finding.message}
        </li>
      ))}
    </ul>
  );
}

/** Whether a field carries a blocking finding (for `aria-invalid`). */
function blocks(findings: Finding[] | undefined): boolean {
  return Boolean(findings?.some((finding) => finding.severity === 'block'));
}

/**
 * A select of the device's own values (its addresses, its interfaces) with a
 * "Custom…" entry for anything else, as the classic wizard had: the operator
 * picks what the device reported instead of typing it, and a value the
 * device does not report - a NAT address, an interface not yet polled, a
 * stored value from before - is shown under "Custom…" and kept.
 */
function ChoiceOrCustom({
  label,
  value,
  options,
  onChange,
  disabled,
  placeholder,
  invalid,
  describedBy,
}: {
  label: string;
  value: string;
  options: Array<{ value: string; label: string }>;
  onChange: (value: string) => void;
  disabled?: boolean;
  placeholder: string;
  invalid?: boolean;
  describedBy?: string;
}) {
  // The operator's own pick of "Custom…" holds while they type, even when
  // the text matches a listed value.
  const [customOpen, setCustomOpen] = useState(false);
  const choice = selectChoice(
    value,
    options.map((option) => option.value),
    customOpen,
  );
  return (
    <div className="space-y-1">
      <Select
        className="bg-bg-card px-2.5 py-1.5 font-mono"
        value={choice}
        disabled={disabled}
        aria-label={label}
        aria-invalid={invalid ? true : undefined}
        aria-describedby={describedBy}
        onChange={(e) => {
          const next = e.target.value;
          if (next === CUSTOM_CHOICE) {
            setCustomOpen(true);
            return;
          }
          setCustomOpen(false);
          onChange(next);
        }}
      >
        {options.length > 0 ? <option value="">— select —</option> : null}
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
        <option value={CUSTOM_CHOICE}>Custom…</option>
      </Select>
      {choice === CUSTOM_CHOICE ? (
        <Input
          mono
          className="bg-bg-card px-2.5 py-1.5"
          type="text"
          value={value}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          aria-label={`${label} (custom)`}
          aria-invalid={invalid ? true : undefined}
          aria-describedby={describedBy}
        />
      ) : null}
    </div>
  );
}

/**
 * The identity a device gets by default: `fwm-<uuid>` (or the peer address
 * for an ip identity), and - for a device with no UUID - its sanitised name,
 * so the field is never left empty with a blocking finding waiting behind it.
 */
function prefilledIdentity(
  type: string,
  device: WizardDevice | undefined,
  peerIp: string,
  label: 'A' | 'B',
): LocalId {
  const identity = defaultIdentity(type, device?.uuid, peerIp || device?.ip_address || '');
  if (identity.value || type === 'ip' || !device) return identity;
  return {
    type: identity.type,
    value: sanitizeFqdnIdentity(device.name, `site-${label.toLowerCase()}`),
  };
}

/** The entries of a list field: split on commas and newlines, blanks dropped. */
function parseList(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split('\n')) {
    for (const part of line.split(',')) {
      const entry = part.trim();
      if (entry) out.push(entry);
    }
  }
  return out;
}

/**
 * The text of a list field while it is being typed.
 *
 * The form stores the PARSED list, and a field rendered straight from it
 * loses the separator the moment it is typed ("a," parses to ["a"] and is
 * drawn back as "a"), so a second entry could only be pasted. The text is
 * kept as typed, and is replaced only when the list changes from OUTSIDE
 * (the device's hints, a device switch, a stored tunnel loading).
 */
function useListText(list: string[], separator: string): [string, (text: string) => void] {
  const [text, setText] = useState(() => list.join(separator));
  const key = list.join('\u0000');
  useEffect(() => {
    setText((current) => (parseList(current).join('\u0000') === key ? current : list.join(separator)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return [text, setText];
}

/**
 * One end of a tunnel.
 *
 * The fields are V1's, and the mapping onto the intent is in
 * `lib/ipsec.ts` `buildIntent` — this component only collects them.
 */
export function IpsecEndForm({
  label,
  value,
  onChange,
  devices,
  hints,
  idTypes,
  otherDeviceId,
  usesLanIface = true,
  findings,
}: IpsecEndFormProps) {
  const set = <K extends keyof EndForm>(key: K, v: EndForm[K]) =>
    onChange({ ...value, [key]: v });

  const device = devices.find((d) => d.id === value.deviceId);
  const interfaces = hints?.interfaces ?? [];
  const lanInterfaces = useMemo(() => interfaces.filter((i) => i.is_lan), [interfaces]);
  const addresses = useMemo(() => addressOptions(hints), [hints]);

  // The device the OPERATOR just picked in this session. Loading a stored
  // tunnel never sets it, so the pick-only defaults below (dynamic, the
  // inside ports) cannot quietly rewrite a saved tunnel when it is reopened.
  const pickedRef = useRef<number | null>(null);
  // The inside ports the operator unticked by hand: the auto-tick must not
  // fight them by ticking a port again on the next keystroke.
  const untickedRef = useRef<Set<string>>(new Set());
  // The operator set "no fixed public address" by hand since the pick. The
  // hints can arrive after that, and their default must not undo the choice.
  const dynamicTouchedRef = useRef(false);

  // When the device changes, the facts that come FROM the device are
  // refilled: the egress interface, the LAN interfaces, the peer IP and the
  // local identity. A device that has never been polled returns nothing, so
  // every field stays editable.
  useEffect(() => {
    if (!device) return;
    const next: EndForm = { ...value, vendor: device.vendor ?? value.vendor };
    const freshPick = pickedRef.current === device.id;
    if (hints) {
      if (hints.suggested_egress && !next.egressIface) next.egressIface = hints.suggested_egress;
      if (usesLanIface && hints.suggested_lan && next.lanIfaces.length === 0) {
        next.lanIfaces = [hints.suggested_lan];
      }
      if (hints.suggested_peer_ip && !next.peerIp) next.peerIp = hints.suggested_peer_ip;
      // The device's own LAN subnets are the obvious starting point for the
      // protected subnets. The legacy console prefilled them from here.
      if (hints.lan_subnets?.length && next.protectedSubnets.length === 0) {
        next.protectedSubnets = [...hints.lan_subnets];
      }
      if (freshPick) {
        // Behind NAT: a device monitored over a private address dials OUT, so
        // its end is dynamic - a private address is not a reachable static
        // peer, and the server blocks that as unroutable. Set both ways on a
        // fresh pick, so switching to a public device clears it again.
        if (!dynamicTouchedRef.current) next.dynamic = isPrivateIPv4(hints.suggested_peer_ip);
        // The inside ports the subnets live on tick themselves.
        if (usesLanIface) {
          next.lanIfaces = autoTickLan(
            next.lanIfaces,
            hints.interfaces,
            next.protectedSubnets,
            untickedRef.current,
          );
        }
        pickedRef.current = null;
      }
    }
    if (!next.localId?.value) {
      next.localId = prefilledIdentity(next.localId?.type ?? 'fqdn', device, next.peerIp, label);
    }
    if (JSON.stringify(next) !== JSON.stringify(value)) onChange(next);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [device?.id, hints]);

  const idError = identityError(value.localId);
  const fieldId = useId();
  const fields = findings?.fields ?? {};
  // A field that is not on screen cannot carry its findings: they go to the
  // end's own list instead, so none is lost.
  const endFindings: Finding[] = [
    ...(findings?.other ?? []),
    ...(usesLanIface ? [] : (fields.inside ?? [])),
  ];
  const findingsId = (slot: EndSlot) =>
    fields[slot]?.length ? `${fieldId}-${slot}-findings` : undefined;
  const peerOptions = addresses.map((option) => ({
    value: option.ip,
    label: `${option.ip} — ${option.label}`,
  }));
  const egressOptions = interfaces.map((iface) => {
    const detail = ifaceDetail(iface);
    return { value: iface.name, label: detail ? `${iface.name} — ${detail}` : iface.name };
  });
  const [subnetText, setSubnetText] = useListText(value.protectedSubnets, '\n');
  const [lanText, setLanText] = useListText(value.lanIfaces, ', ');

  const pickDevice = (deviceId: number) => {
    pickedRef.current = deviceId || null;
    untickedRef.current = new Set();
    dynamicTouchedRef.current = false;
    onChange(switchEndDevice(value, deviceId));
  };

  const toggleLan = (name: string, checked: boolean) => {
    if (checked) untickedRef.current.delete(name);
    else untickedRef.current.add(name);
    set(
      'lanIfaces',
      checked ? [...value.lanIfaces, name] : value.lanIfaces.filter((n) => n !== name),
    );
  };

  // An ACTIVE edit of the protected subnets re-derives the inside ports.
  const changeSubnets = (text: string) => {
    setSubnetText(text);
    const protectedSubnets = parseList(text);
    onChange({
      ...value,
      protectedSubnets,
      lanIfaces: usesLanIface
        ? autoTickLan(value.lanIfaces, interfaces, protectedSubnets, untickedRef.current)
        : value.lanIfaces,
    });
  };

  // Changing the egress interface re-defaults the peer IP to that
  // interface's address - unless the operator typed an address of their own
  // (one that is not any of the device's detected addresses), which is never
  // overwritten.
  const changeEgress = (egressIface: string) => {
    const next: EndForm = { ...value, egressIface };
    const typedByHand =
      value.peerIp !== '' && !addresses.some((option) => option.ip === value.peerIp);
    const implied = egressPeerAddress(hints, egressIface);
    if (implied && !typedByHand && !value.dynamic) next.peerIp = implied;
    onChange(next);
  };

  // Changing the identity type refills the value only while it still IS the
  // default: a value the operator typed (or one stored on the tunnel) is kept.
  const changeIdType = (type: string) => {
    const current = value.localId?.value ?? '';
    const currentDefault = prefilledIdentity(
      value.localId?.type ?? 'fqdn',
      device,
      value.peerIp,
      label,
    ).value;
    const untouched = current === '' || current === currentDefault;
    set('localId', {
      type,
      value: untouched ? prefilledIdentity(type, device, value.peerIp, label).value : current,
    });
  };

  return (
    <div className="space-y-3 rounded-lg border border-border bg-bg-panel p-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-text">End {label}</span>
        {device ? (
          <span className="font-mono text-[10px] text-text-faint">
            {device.vendor ?? 'unknown vendor'}
          </span>
        ) : null}
      </div>

      {/*
        What the last preview said about THIS end, on the end itself, so a
        finding does not have to be matched to a field by hand.
      */}
      {endFindings.length > 0 ? (
        <ul className="space-y-1">
          {endFindings.map((finding, index) => (
            <li
              key={`${finding.code}-${index}`}
              className={cn(
                'rounded border px-2 py-1 text-[10px]',
                finding.severity === 'block'
                  ? 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text'
                  : 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text',
              )}
            >
              <span className="font-semibold">{finding.code}</span> — {finding.message}
            </li>
          ))}
        </ul>
      ) : null}

      <label className="block">
        <span className="mb-1 block text-[11px] font-medium text-text-dim">Device</span>
        <Select  className="bg-bg-card px-2.5 py-1.5"
          value={value.deviceId || ''}
          onChange={(e) => pickDevice(Number(e.target.value) || 0)}
          aria-label={`End ${label} device`}

        >
          <option value="">Select a device…</option>
          {devices.map((d) => (
            <option key={d.id} value={d.id} disabled={d.id === otherDeviceId}>
              {d.name}
              {d.vendor ? ` (${d.vendor})` : ''}
              {d.ip_address ? ` · ${d.ip_address}` : ''}
              {retiredSuffix(d.retired_at)}
            </option>
          ))}
        </Select>
        {otherDeviceId !== null && value.deviceId === otherDeviceId ? (
          <span className="mt-1 block text-[10px] text-sig-crit-text">
            The two ends cannot be the same device.
          </span>
        ) : null}
      </label>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <span className="mb-1 block text-[11px] font-medium text-text-dim">
            Public address (peer IP)
          </span>
          {/* Keyed by device: a new device starts from its own list. */}
          <ChoiceOrCustom
            key={`peer-${value.deviceId}`}
            label={`End ${label} public address`}
            value={value.peerIp}
            options={peerOptions}
            disabled={value.dynamic}
            onChange={(peerIp) => set('peerIp', peerIp)}
            placeholder="203.0.113.9"
            invalid={blocks(fields.peer)}
            describedBy={findingsId('peer')}
          />
          <FieldFindings id={findingsId('peer')} findings={fields.peer} />
        </div>
        <div>
          <span className="mb-1 block text-[11px] font-medium text-text-dim">Egress interface</span>
          <ChoiceOrCustom
            key={`egress-${value.deviceId}`}
            label={`End ${label} egress interface`}
            value={value.egressIface}
            options={egressOptions}
            onChange={changeEgress}
            placeholder="wan"
            invalid={blocks(fields.egress)}
            describedBy={findingsId('egress')}
          />
          <FieldFindings id={findingsId('egress')} findings={fields.egress} />
        </div>
      </div>

      <label className="flex items-center gap-2 text-[11px] text-text-dim">
        <input
          type="checkbox"
          checked={value.dynamic}
          onChange={(e) => {
            dynamicTouchedRef.current = true;
            set('dynamic', e.target.checked);
          }}
          className="h-3.5 w-3.5 rounded accent-accent"
        />
        No fixed public address — this site initiates (behind NAT or on a dynamic IP)
      </label>

      {usesLanIface ? (
        <div>
          <span className="mb-1 block text-[11px] font-medium text-text-dim">
            Inside (LAN) interface(s)
          </span>
          {lanInterfaces.length > 0 ? (
            <div className="mb-1 space-y-1">
              {lanInterfaces.map((iface) => {
                const detail = ifaceDetail(iface);
                return (
                  <label
                    key={iface.name}
                    className="flex items-start gap-1.5 text-[11px] text-text-dim"
                  >
                    <input
                      type="checkbox"
                      checked={value.lanIfaces.includes(iface.name)}
                      onChange={(e) => toggleLan(iface.name, e.target.checked)}
                      className="mt-0.5 h-3.5 w-3.5 rounded accent-accent"
                    />
                    <span>
                      <span className="font-mono text-text">{iface.name}</span>
                      {/* The port's networks are what make the choice
                          checkable against the protected subnets. */}
                      {detail ? <span className="ml-1 text-text-faint">{detail}</span> : null}
                    </span>
                  </label>
                );
              })}
              <p className="text-[10px] text-text-faint">
                The ports whose networks overlap the protected subnets tick themselves. Tick another
                if it carries a subnet routed behind it.
              </p>
            </div>
          ) : (
            <p className="mb-1 text-[10px] text-text-faint">
              No LAN interfaces detected — name them below.
            </p>
          )}
          <Input  mono className="bg-bg-card px-2.5 py-1.5"
            type="text"
            aria-label={`End ${label} LAN interface names`}
            value={lanText}
            onChange={(e) => {
              setLanText(e.target.value);
              set('lanIfaces', parseList(e.target.value));
            }}
            placeholder="Comma-separated interface names"
            aria-invalid={blocks(fields.inside) ? true : undefined}
            aria-describedby={findingsId('inside')}
          />
          <FieldFindings id={findingsId('inside')} findings={fields.inside} />
        </div>
      ) : (
        <p className="text-[10px] text-text-faint">
          {device?.vendor ?? 'This vendor'} writes subnet-scoped rules that name no inside interface,
          so there is none to choose here.
        </p>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <label className="block">
          <span className="mb-1 block text-[11px] font-medium text-text-dim">
            Local identity type
          </span>
          <Select  className="bg-bg-card px-2.5 py-1.5"
            value={value.localId?.type ?? 'fqdn'}
            onChange={(e) => changeIdType(e.target.value)}
            aria-label={`End ${label} identity type`}

          >
            {(idTypes.length > 0 ? idTypes : [...ID_TYPES]).map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </Select>
        </label>
        <div>
          <label className="block">
            <span className="mb-1 block text-[11px] font-medium text-text-dim">
              Local identity
            </span>
            <input
              type="text"
              maxLength={IDENTITY_MAX_LENGTH}
              value={value.localId?.value ?? ''}
              onChange={(e) =>
                set('localId', { type: value.localId?.type ?? 'fqdn', value: e.target.value })
              }
              aria-invalid={idError || blocks(fields.id) ? true : undefined}
              aria-describedby={findingsId('id')}
              className={cn(
                'w-full rounded-md border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text',
                (idError || blocks(fields.id)) && 'border-sig-crit',
              )}
            />
            {idError ? (
              <span className="mt-1 block text-[10px] text-sig-crit-text">{idError}</span>
            ) : (
              <span className="mt-1 block text-[10px] text-text-faint">
                Defaults to this device&apos;s UUID, so a replacement device never presents a retired
                one&apos;s identity. At most {IDENTITY_MAX_LENGTH} characters.
              </span>
            )}
          </label>
          <FieldFindings id={findingsId('id')} findings={fields.id} />
        </div>
      </div>

      <div>
        <label className="block">
          <span className="mb-1 block text-[11px] font-medium text-text-dim">
            Protected subnets
          </span>
          <Textarea  className="bg-bg-card px-2.5 py-1.5 font-mono"
            rows={2}
            value={subnetText}
            onChange={(e) => changeSubnets(e.target.value)}
            placeholder={'192.168.113.0/24\n192.168.114.0/24'}
            aria-invalid={blocks(fields.subnets) ? true : undefined}
            aria-describedby={findingsId('subnets')}
          />
        </label>
        <FieldFindings id={findingsId('subnets')} findings={fields.subnets} />
      </div>

      <div>
        <label className="block">
          <span className="mb-1 block text-[11px] font-medium text-text-dim">
            Gateway (optional)
          </span>
          <Input  mono className="bg-bg-card px-2.5 py-1.5"
            type="text"
            value={value.gateway}
            onChange={(e) => set('gateway', e.target.value)}
            placeholder="Only for a self-lockout workaround"
            aria-invalid={blocks(fields.gateway) ? true : undefined}
            aria-describedby={findingsId('gateway')}
          />
        </label>
        <FieldFindings id={findingsId('gateway')} findings={fields.gateway} />
      </div>
    </div>
  );
}
