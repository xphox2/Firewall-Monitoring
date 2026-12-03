/**
 * The fleet capability view — GET /admin/api/capabilities.
 *
 * Without `feature` the server lists the feature vocabulary: each feature
 * and the normalised log fields it needs. With `?feature=<name>` it answers
 * which active devices can report that feature, one verdict per device:
 * supported, degraded (every field arrives but one is partial or depends on
 * a log option), inactive (the vendor can send it but nothing arrived in the
 * window) or unsupported (the vendor cannot send a field at all).
 */
import { capabilityTone, stateLabel, type CapabilityTone } from './device-capabilities';

type Wire = Record<string, unknown>;

function asObject(value: unknown): Wire {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Wire) : {};
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

export interface CapabilityFeature {
  name: string;
  fields: string[];
}

export interface CapabilityCatalogue {
  features: CapabilityFeature[];
  windowHours: number;
}

export function normaliseCapabilityCatalogue(raw: unknown): CapabilityCatalogue {
  const body = asObject(raw);
  const features = Object.entries(asObject(body.features))
    .map(([name, fields]) => ({ name, fields: strings(fields) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return { features, windowHours: Number(body.window_hours) || 24 };
}

export interface FleetVerdict {
  deviceId: number;
  name: string;
  vendor: string;
  state: string;
  /** The fields that decided the verdict (empty when supported). */
  fields: string[];
}

export interface FleetCapability {
  feature: string;
  fields: string[];
  windowHours: number;
  devices: FleetVerdict[];
}

const VERDICT_ORDER = ['supported', 'degraded', 'inactive', 'unsupported'] as const;

export function normaliseFleetCapability(raw: unknown): FleetCapability {
  const body = asObject(raw);
  const devices = (Array.isArray(body.devices) ? body.devices : [])
    .map((row) => {
      const r = asObject(row);
      return {
        deviceId: Number(r.device_id) || 0,
        name: typeof r.name === 'string' ? r.name : '',
        vendor: typeof r.vendor === 'string' ? r.vendor : '',
        state: typeof r.state === 'string' ? r.state : '',
        fields: strings(r.fields),
      };
    })
    .filter((row) => row.deviceId > 0);
  return {
    feature: typeof body.feature === 'string' ? body.feature : '',
    fields: strings(body.fields),
    windowHours: Number(body.window_hours) || 24,
    devices,
  };
}

/** How many devices fall under each verdict, in the order the view lists them. */
export function verdictCounts(devices: FleetVerdict[]): Array<{ state: string; count: number }> {
  const counts = new Map<string, number>();
  for (const d of devices) counts.set(d.state, (counts.get(d.state) ?? 0) + 1);
  const known = VERDICT_ORDER.map((state) => ({ state, count: counts.get(state) ?? 0 }));
  const other = [...counts.entries()]
    .filter(([state]) => !(VERDICT_ORDER as readonly string[]).includes(state))
    .map(([state, count]) => ({ state, count }));
  return [...known, ...other];
}

/** What a verdict means for the operator, in one sentence. */
export function verdictExplanation(state: string, fields: string[], windowHours: number): string {
  const list = fields.length ? fields.join(', ') : 'a required field';
  switch (state) {
    case 'supported':
      return `Every field arrived in the last ${windowHours} h.`;
    case 'degraded':
      return `Arrives, but ${list} is partial or depends on a log option.`;
    case 'inactive':
      return `The vendor can send ${list}, but none arrived in the last ${windowHours} h — check the device's log settings.`;
    case 'unsupported':
      return `The vendor cannot send ${list}.`;
    default:
      return stateLabel(state);
  }
}

/** "deny_analytics" → "Deny analytics". */
export function featureLabel(name: string): string {
  const words = name.replace(/_/g, ' ').trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : 'Unknown';
}

export function verdictTone(state: string): CapabilityTone {
  return state === 'inactive' ? 'warn' : capabilityTone(state);
}

export { stateLabel };
