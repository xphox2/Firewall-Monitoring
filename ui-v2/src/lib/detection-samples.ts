/**
 * The sampled flows behind a detection, and the link to them on the Flows
 * page.
 *
 * `GET /admin/api/flows` takes `src_addr`, `dst_addr` and `dst_port`
 * (handlers_analytics.go, GetFlowSamples). The Flows PAGE names the same
 * filters `src`, `dst` and `dport` in its own URL (lib/flow-url.ts).
 */

/** One row of `GET /admin/api/flows`. */
export interface FlowSampleRow {
  id: number;
  timestamp: string;
  src_addr: string;
  dst_addr: string;
  src_port?: number;
  dst_port?: number;
  protocol?: number;
  bytes?: number;
  packets?: number;
  /** Stored enrichment (the flows list carries it); a live lookup fills gaps. */
  src_country?: string | null;
  dst_country?: string | null;
  src_asn?: number | null;
  dst_asn?: number | null;
  src_asn_org?: string | null;
  dst_asn_org?: string | null;
}

export interface DetectionEndpoints {
  srcAddr: string;
  dstAddr?: string | null;
  dstPort?: number | null;
}

/** How far back the samples are looked up, in hours (7 days). */
export const DETECTION_SAMPLES_HOURS = 168;

/** How many samples are shown. */
export const DETECTION_SAMPLES_LIMIT = 25;

function validPort(port: number | null | undefined): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port > 0 && port <= 65535;
}

/** The query for the samples of one detection. */
export function buildDetectionSamplesQuery(d: DetectionEndpoints): string {
  const params = new URLSearchParams({
    limit: String(DETECTION_SAMPLES_LIMIT),
    hours: String(DETECTION_SAMPLES_HOURS),
    src_addr: d.srcAddr.trim(),
  });
  const dst = String(d.dstAddr ?? '').trim();
  if (dst) params.set('dst_addr', dst);
  if (validPort(d.dstPort)) params.set('dst_port', String(d.dstPort));
  return params.toString();
}

/** The Flows page, on its samples tab, filtered to one detection. */
export function detectionFlowsLink(d: DetectionEndpoints): string {
  const params = new URLSearchParams({
    hours: String(DETECTION_SAMPLES_HOURS),
    tab: 'samples',
    src: d.srcAddr.trim(),
  });
  const dst = String(d.dstAddr ?? '').trim();
  if (dst) params.set('dst', dst);
  if (validPort(d.dstPort)) params.set('dport', String(d.dstPort));
  return `/flows?${params.toString()}`;
}
