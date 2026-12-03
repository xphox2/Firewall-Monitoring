import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, {
  type Core,
  type EdgeSingular,
  type ElementDefinition,
  type NodeSingular,
  type StylesheetJson,
} from 'cytoscape';
import fcose from 'cytoscape-fcose';
import { Maximize2, Minus, Plus, RotateCcw, Save, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { drawnLabel, stripBidiControls } from '@/lib/bidi';
import { useTheme } from '@/lib/theme';
import {
  MAP_TYPE_FILTERS,
  OFFNET_CLOUD_ID,
  bundleEdges,
  deviceTapTarget,
  hideDownEdges,
  isStaleLink,
  linkColour,
  mapTypeFilterFor,
  normalizePositions,
  type MapFocus,
  type MapPosition,
} from '@/lib/topology';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { TopologyParticles } from '@/components/topology/topology-particles';
import { Button } from '@/components/ui/button';

cytoscape.use(fcose);

export interface MapNode {
  id: string;
  deviceId?: number;
  label: string;
  kind: 'device' | 'external';
  siteId?: number | null;
  siteName?: string;
  status?: string;
  ip?: string;
  /** Logical VPN tunnels up / in total, drawn under the name. */
  vpnUp?: number;
  vpnTotal?: number;
}

export interface MapEdge {
  id: string;
  source: string;
  target: string;
  kind: 'connection' | 'tunnel';
  label?: string;
  status?: string;
  /** Connection row id — set for declared device connections, not VPN tunnels. */
  connectionId?: number;
  /**
   * The connection TYPE this edge is filtered by on the map ("ipsec",
   * "ethernet", "offnet", …). The server's allowlist is the vocabulary.
   */
  type?: string;
  /** Inferred from ARP alone - the lowest confidence, drawn dashed. */
  inferred?: boolean;
}

export interface MapSite {
  id: number;
  name: string;
}

type LinkFilter = 'all' | 'connection' | 'tunnel';

/** Node positions are a per-browser preference, not server state. */
const LAYOUT_STORAGE = 'fwmon.v2.topology.positions.v1';

const FCOSE_LAYOUT = {
  name: 'fcose',
  animate: false,
  quality: 'default',
  nodeSeparation: 60,
  idealEdgeLength: 90,
  nodeRepulsion: 6000,
  padding: 24,
};

interface MapColours {
  // The alert rings.
  crit: string;
  warn: string;
  base: string;
  // The link colours.
  up: string;
  down: string;
  unknown: string;
  // The graph's surfaces and labels.
  siteBg: string;
  siteBorder: string;
  labelFaint: string;
  labelDim: string;
  /** The halo behind a label, so it reads against the card behind it. */
  halo: string;
  bundleLabel: string;
  selected: string;
}

/*
 * The fallbacks, one set per theme.
 *
 * The fallback is used only when the DOM cannot be read, and the OLD one
 * was the dark theme's — so in light mode a read failure painted the whole
 * graph dark on a white card. The theme is known from the document's
 * `data-theme`, so the fallback follows it.
 */
const MAP_FALLBACK_DARK: MapColours = {
  crit: '#f2555a',
  warn: '#e7b53c',
  base: '#3b4654',
  up: '#36c98a',
  down: '#f2555a',
  unknown: '#8b949e',
  siteBg: '#1f2630',
  siteBorder: '#3b4654',
  labelFaint: '#8b949e',
  labelDim: '#c9d1d9',
  halo: '#161b22',
  bundleLabel: '#e6edf3',
  selected: '#4c8dff',
};

const MAP_FALLBACK_LIGHT: MapColours = {
  crit: '#c8323a',
  warn: '#9a6b0e',
  base: '#b9c4d0',
  up: '#138a5e',
  down: '#c8323a',
  unknown: '#4a5c66',
  siteBg: '#eaeef3',
  siteBorder: '#b9c4d0',
  labelFaint: '#4a5c66',
  labelDim: '#2d3d45',
  halo: '#ffffff',
  bundleLabel: '#16242c',
  selected: '#2563eb',
};

/** The fallback for the theme the document is in. */
function mapFallback(): MapColours {
  try {
    if (document.documentElement.getAttribute('data-theme') === 'light') {
      return MAP_FALLBACK_LIGHT;
    }
  } catch {
    // A document that cannot be read has no theme to read.
  }
  return MAP_FALLBACK_DARK;
}

/**
 * Read the graph's colours from the theme's CSS variables.
 *
 * The map used to hardcode sixteen of them, and the Cytoscape instance was
 * created ONCE — so in light mode the graph rendered with dark-theme colours
 * on a white card, and never corrected itself. Every colour is now a token,
 * and the stylesheet is re-applied when the theme changes.
 */
function readMapColours(): MapColours {
  const fallback = mapFallback();
  try {
    const style = getComputedStyle(document.documentElement);
    const read = (name: string, fallbackValue: string) =>
      style.getPropertyValue(name).trim() || fallbackValue;
    return {
      crit: read('--fwmon-sig-crit', fallback.crit),
      warn: read('--fwmon-sig-warn', fallback.warn),
      base: read('--fwmon-border-strong', fallback.base),
      up: read('--fwmon-sig-ok', fallback.up),
      down: read('--fwmon-sig-crit', fallback.down),
      unknown: read('--fwmon-text-faint', fallback.unknown),
      siteBg: read('--fwmon-panel-bg', fallback.siteBg),
      siteBorder: read('--fwmon-border-strong', fallback.siteBorder),
      labelFaint: read('--fwmon-text-faint', fallback.labelFaint),
      labelDim: read('--fwmon-text-dim', fallback.labelDim),
      halo: read('--fwmon-card-bg', fallback.halo),
      bundleLabel: read('--fwmon-text', fallback.bundleLabel),
      selected: read('--fwmon-accent', fallback.selected),
    };
  } catch {
    return fallback;
  }
}

function severityRing(
  severity: string | undefined,
  colours: MapColours = MAP_FALLBACK_DARK,
): { colour: string; width: number } {
  const value = String(severity ?? '').toLowerCase();
  if (value === 'critical') return { colour: colours.crit, width: 3 };
  if (value === 'warning') return { colour: colours.warn, width: 3 };
  return { colour: colours.base, width: 2 };
}

function loadSavedPositions(): Record<string, MapPosition> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = window.localStorage.getItem(LAYOUT_STORAGE);
    if (!raw) return {};
    return normalizePositions(JSON.parse(raw));
  } catch {
    return {};
  }
}

function snapshotPositions(cy: Core): Record<string, MapPosition> {
  const out: Record<string, MapPosition> = {};
  cy.nodes().forEach((node) => {
    if (node.data('kind') === 'site') return;
    const { x, y } = node.position();
    out[node.id()] = { x: Math.round(x * 100) / 100, y: Math.round(y * 100) / 100 };
  });
  return out;
}

function bundleMemberIds(element: EdgeSingular): string[] {
  return String(element.data('members') ?? '')
    .split(',')
    .filter(Boolean);
}

/** Add/remove only the structural classes; keep runtime `shown`/`expanded`. */
function syncStructuralClasses(
  element: NodeSingular | EdgeSingular,
  classes?: string | string[],
): void {
  const tokens = Array.isArray(classes) ? classes : String(classes ?? '').split(/\s+/);
  const next = new Set(tokens.filter(Boolean));
  for (const cls of ['bundle', 'sublane']) {
    if (next.has(cls)) {
      element.addClass(cls);
      continue;
    }
    if (cls === 'sublane') element.removeClass('shown');
    if (cls === 'bundle') element.removeClass('expanded');
    element.removeClass(cls);
  }
}

function placeNearNeighbours(node: NodeSingular): void {
  const relatives = node.neighborhood().nodes();
  if (relatives.nonempty()) {
    let x = 0;
    let y = 0;
    let count = 0;
    relatives.forEach((relative) => {
      const position = relative.position();
      x += position.x;
      y += position.y;
      count += 1;
    });
    node.position({ x: x / count + 40, y: y / count + 40 });
    return;
  }
  node.position({ x: 240 + Math.random() * 120, y: 180 + Math.random() * 120 });
}

/** The longest device name drawn in full under a node. */
const NODE_NAME_MAX = 22;

/**
 * The text under a device node: the name, the address and the VPN health.
 * An external node (a peer, the Internet cloud) keeps its bare label.
 */
export function nodeLabel(node: MapNode): string {
  // The canvas draws the name as text, so bidi controls in it are removed
  // first: they would visually reorder the name the operator reads.
  if (node.kind !== 'device') return stripBidiControls(node.label);
  const lines = [drawnLabel(node.label, NODE_NAME_MAX)];
  if (node.ip) lines.push(node.ip);
  if ((node.vpnTotal ?? 0) > 0) lines.push(`VPN ${node.vpnUp ?? 0}/${node.vpnTotal}`);
  return lines.join('\n');
}

/**
 * Apply (or clear) the map focus: everything but the target, its links and
 * its site is dimmed and the target is ringed.
 *
 * Returns the target, EMPTY when it is not on the map (yet): the caller
 * retries after the next reconcile, so a deep link that arrives before the
 * devices have loaded still lands. The viewport is not touched here - the
 * caller fits ONCE per focus, never on a poll.
 */
export function applyMapFocus(cy: Core, focus: MapFocus | null) {
  cy.elements().removeClass('dimmed').removeClass('focused');
  if (!focus) return cy.collection();
  let target = cy.collection();
  if (focus.kind === 'device') {
    target = cy.getElementById(`dev-${focus.id}`);
  } else {
    const unassigned = focus.id === 'unassigned';
    target = cy.nodes().filter((node) => {
      if (node.data('kind') !== 'device') return false;
      const siteId = node.data('siteId');
      return unassigned ? siteId == null || siteId === 0 : String(siteId ?? '') === focus.id;
    });
    if (!unassigned) target = target.union(cy.getElementById(`site-${focus.id}`));
  }
  if (target.empty()) return target;
  const keep = target.union(target.connectedEdges()).union(target.nodes().parent());
  cy.elements().not(keep).addClass('dimmed');
  target.addClass('focused');
  return target;
}

export interface SyncState {
  saved: Record<string, MapPosition>;
  session: Record<string, MapPosition>;
  expandedKeys: Set<string>;
  laidOut: boolean;
}

/**
 * Reconcile the graph in place. Cytoscape is created once; data polls only
 * update element data and membership, so node positions and the viewport are
 * never reset by a refresh. The layout runs exactly once, unless the caller
 * deliberately runs it again (Reset layout).
 */
export function syncElements(
  cy: Core,
  definitions: ElementDefinition[],
  state: SyncState,
): boolean {
  const startedEmpty = cy.nodes().length === 0;
  const desired = new Map<string, ElementDefinition>();
  for (const definition of definitions) desired.set(String(definition.data.id), definition);

  // Edges first, then detach children from stale compounds (removing a parent
  // would take its children with it), then remove the stale nodes.
  cy.edges()
    .filter((edge) => !desired.has(edge.id()))
    .remove();
  const staleNodes: NodeSingular[] = [];
  cy.nodes().forEach((node) => {
    if (!desired.has(node.id())) staleNodes.push(node);
  });
  // Detach children before removing a compound parent: removing the parent
  // would otherwise take its children with it.
  for (const parent of staleNodes.filter((node) => node.isParent())) {
    parent.children().move({ parent: null });
  }
  for (const node of staleNodes) node.remove();

  const newNodes: string[] = [];
  for (const definition of definitions) {
    const id = String(definition.data.id);
    const existing = cy.getElementById(id) as NodeSingular | EdgeSingular;
    if (existing.nonempty()) {
      if (existing.isNode()) {
        // Preserve the live alert ring (owned by its own effect) and reparent
        // explicitly: data('parent') alone does not update compound bounds.
        const { ring: _ring, ringWidth: _ringWidth, parent, ...rest } = definition.data;
        existing.data(rest as never);
        const parentCollection = existing.parent();
        const currentParent = parentCollection.nonempty() ? parentCollection.first().id() : null;
        const nextParent = typeof parent === 'string' && parent ? parent : null;
        if (currentParent !== nextParent) existing.move({ parent: nextParent });
      } else {
        existing.data(definition.data);
        // source/target are immutable data keys: move the edge explicitly when
        // a connection's endpoints were re-assigned between polls.
        const edgeData = definition.data as { source?: string; target?: string };
        const source = String(edgeData.source ?? '');
        const target = String(edgeData.target ?? '');
        if (
          source &&
          target &&
          (existing.source().id() !== source || existing.target().id() !== target)
        ) {
          existing.move({ source, target });
        }
      }
      syncStructuralClasses(existing, definition.classes);
      continue;
    }
    const added = cy.add(definition);
    if (added.isNode()) newNodes.push(id);
  }

  for (const id of newNodes) {
    const node = cy.getElementById(id);
    if (!node.nonempty() || node.data('kind') === 'site') continue;
    const saved = state.session[id] ?? state.saved[id];
    if (saved) {
      node.position(saved);
      continue;
    }
    // A fresh graph is laid out below; later arrivals are placed next to the
    // devices they connect to rather than moving everything else.
    if (state.laidOut) placeNearNeighbours(node);
  }

  // A remount (StrictMode, changing routes) starts a new, empty graph and must
  // run the initial layout again even though the old instance had laid out.
  let laidOut = state.laidOut && !startedEmpty;
  if (!laidOut) {
    const placeable = cy.nodes().filter((node) => node.data('kind') !== 'site');
    if (placeable.length > 0) {
      let positioned = 0;
      placeable.forEach((node) => {
        const saved = state.saved[node.id()] ?? state.session[node.id()];
        if (!saved) return;
        node.position(saved);
        positioned += 1;
      });
      if (positioned === 0) {
        cy.layout(FCOSE_LAYOUT as never).run();
      } else {
        // A saved layout missing some (new) nodes: lay out only those, so the
        // saved positions stay exactly where the operator put them.
        const missing = placeable.filter(
          (node) => !state.saved[node.id()] && !state.session[node.id()],
        );
        if (missing.nonempty()) {
          cy.layout({ ...FCOSE_LAYOUT, eles: missing, fit: false } as never).run();
        }
      }
      cy.fit(undefined, 40);
      laidOut = true;
    }
  }

  // Re-apply expanded bundles after every reconcile (filter toggles rebuild the
  // membership, but the operator's expansion intent survives).
  cy.edges('.bundle').forEach((bundle) => {
    const key = String(bundle.data('bundleKey') ?? '');
    if (!state.expandedKeys.has(key)) return;
    bundle.addClass('expanded');
    for (const id of bundleMemberIds(bundle)) cy.getElementById(id).addClass('shown');
  });

  return laidOut;
}

/**
 * The graph's stylesheet, as a function of the theme's colours.
 *
 * It used to be a literal with sixteen hardcoded colours, and the graph
 * was created once — so in light mode it rendered dark-theme colours on a
 * white card. It is now rebuilt from the tokens whenever the theme
 * changes.
 */
function mapStyle(colours: MapColours): StylesheetJson {
  return [
      {
        selector: 'node[kind="site"]',
        style: {
          shape: 'round-rectangle',
          'background-color': colours.siteBg,
          'background-opacity': 0.35,
          'border-color': colours.siteBorder,
          'border-width': 1,
          label: 'data(label)',
          'text-valign': 'top',
          'text-halign': 'center',
          'font-size': 10,
          color: colours.labelFaint,
          padding: '22px',
        },
      },
      {
        selector: 'node[kind="device"]',
        style: {
          'background-color': 'data(colour)',
          width: 22,
          height: 22,
          'border-width': 'data(ringWidth)',
          'border-color': 'data(ring)',
          label: 'data(label)',
          // The label is three short lines: name, address, VPN health.
          'text-wrap': 'wrap',
          'text-valign': 'bottom',
          'text-margin-y': 4,
          'font-size': 9,
          color: colours.labelDim,
          'text-outline-width': 2,
          'text-outline-color': colours.halo,
          // The label is part of the target: its "VPN up/total" line opens
          // the tunnel panel, the rest of the device its open alerts.
          'text-events': 'yes',
        },
      },
      {
        selector: 'node[kind="external"]',
        style: {
          shape: 'diamond',
          'background-color': 'data(colour)',
          width: 16,
          height: 16,
          label: 'data(label)',
          'text-valign': 'bottom',
          'text-margin-y': 3,
          'font-size': 8,
          color: colours.labelFaint,
          'text-outline-width': 2,
          'text-outline-color': colours.halo,
        },
      },
      {
        selector: 'edge[kind="connection"]',
        style: {
          width: 2,
          'line-color': 'data(colour)',
          'curve-style': 'bezier',
          label: 'data(label)',
          'font-size': 7,
          color: colours.labelFaint,
          'text-rotation': 'autorotate',
          'text-wrap': 'wrap',
          'text-max-width': '90px',
          'text-outline-width': 2,
          'text-outline-color': colours.halo,
        },
      },
      {
        selector: 'edge[kind="tunnel"]',
        style: {
          width: 1.5,
          'line-color': 'data(colour)',
          'line-style': 'dashed',
          'curve-style': 'bezier',
          label: 'data(label)',
          'font-size': 7,
          color: colours.labelFaint,
          'text-rotation': 'autorotate',
          'text-outline-width': 2,
          'text-outline-color': colours.halo,
        },
      },
      {
        // Line style as confidence: a link inferred from ARP alone, or one
        // whose evidence has gone stale, is dashed.
        selector: 'edge[kind="connection"][?dashed]',
        style: { 'line-style': 'dashed' },
      },
      {
        selector: 'edge.bundle',
        style: {
          width: 3.5,
          'font-size': 8,
          'font-weight': 'bold',
          color: colours.bundleLabel,
        },
      },
      {
        // Expanded: the carrier disappears and its members take over.
        selector: 'edge.bundle.expanded',
        style: { display: 'none' },
      },
      {
        // Members exist in the graph from the start (so expanding never
        // needs a rebuild/re-layout) but are hidden until their bundle opens.
        selector: 'edge.sublane',
        style: { display: 'none' },
      },
      {
        selector: 'edge.sublane.shown',
        style: { display: 'element', 'font-size': 7 },
      },
      {
        // Focus: everything outside the target and its links steps back.
        selector: '.dimmed',
        style: { opacity: 0.18 },
      },
      {
        selector: 'node.focused',
        style: {
          'overlay-color': colours.selected,
          'overlay-opacity': 0.3,
          'overlay-padding': 5,
        },
      },
      {
        selector: 'node:selected',
        style: {
          // A halo, not a border override: the alert ring must stay visible
          // while a node is selected.
          'overlay-color': colours.selected,
          'overlay-opacity': 0.25,
          'overlay-padding': 3,
        },
      },
    
  ];
}

export function TopologyMap({
  sites,
  nodes,
  edges,
  severityByDevice,
  severitySignature,
  onSelectDevice,
  onOpenDeviceAlerts,
  onSelectConnection,
  onSelectOffnet,
  focus,
  onClearFocus,
}: {
  sites: MapSite[];
  nodes: MapNode[];
  edges: MapEdge[];
  /** Device id → alert severity; applied as node rings without rebuilding. */
  severityByDevice?: Map<number, string>;
  severitySignature?: string;
  /** The VPN line of a device node was tapped: its tunnel panel. */
  onSelectDevice?: (deviceId: number) => void;
  /** The device itself was tapped: its open alerts, in one click. */
  onOpenDeviceAlerts?: (deviceId: number) => void;
  onSelectConnection?: (connectionId: number) => void;
  /** The "N connected" line (or its cloud) of one device was clicked. */
  onSelectOffnet?: (deviceId: number) => void;
  /** The site or device the map is focused on (`?focus=`), if any. */
  focus?: MapFocus | null;
  onClearFocus?: () => void;
}) {
  const { theme } = useTheme();
  // The graph's colours, resolved from the theme's CSS variables. They are
  // state so the elements that carry them (the link colours) are rebuilt when
  // the theme changes, and a ref so the stylesheet can be applied to the
  // graph without rebuilding it.
  const [colours, setColours] = useState<MapColours>(() => mapFallback());
  const coloursRef = useRef<MapColours>(mapFallback());
  const hostRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  // The graph instance in state, so the particle layer can depend on it: the
  // graph is created once in an effect, and a child effect would run BEFORE
  // the parent's, so a ref read at mount time would still be null.
  const [cyCore, setCyCore] = useState<Core | null>(null);
  // useState's function initializer reads localStorage once, not every render.
  const [initialSavedPositions] = useState(loadSavedPositions);
  const savedPositionsRef = useRef<Record<string, MapPosition>>(initialSavedPositions);
  // Positions moved in this session, saved or not: a data poll must never
  // snap a node back before the operator has pressed Save.
  const sessionPositionsRef = useRef<Record<string, MapPosition>>({});
  const laidOutRef = useRef(false);
  // The focus token the viewport was already fitted to.
  const fittedFocusRef = useRef('');
  // Survives element reconciles so an expanded bundle stays open.
  const expandedRef = useRef<Set<string>>(new Set());
  const [showSites, setShowSites] = useState(true);
  const [linkFilter, setLinkFilter] = useState<LinkFilter>('all');
  const [groupTunnels, setGroupTunnels] = useState(true);
  // The per-TYPE filters. A type that is switched off is not drawn at all -
  // the legacy console's "IPSec / SSL / GRE / Direct / VXLAN / L3VLAN /
  // Off-net" buttons (web/admin/admin.html:398-406).
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(() => new Set());
  // "Hide DOWN": the down links (and the sublanes of a down bundle) are not
  // drawn, so a wallboard shows only what works.
  const [hideDown, setHideDown] = useState(false);
  const [selected, setSelected] = useState<MapNode | null>(null);
  const [dirty, setDirty] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const cardRef = useRef<HTMLDivElement | null>(null);

  const palette = useMemo(
    () => ({ up: colours.up, down: colours.down, unknown: colours.unknown }),
    [colours],
  );

  const toggleType = useCallback((filterId: string) => {
    setHiddenTypes((prev) => {
      const next = new Set(prev);
      if (next.has(filterId)) next.delete(filterId);
      else next.add(filterId);
      return next;
    });
  }, []);

  /**
   * Whether an edge survives the type filters.
   *
   * An edge with a type no button covers is always drawn: a link that could
   * not be switched off would be a link the operator could never reason
   * about. "Hide DOWN" is applied later, to the edges as drawn, because a
   * bundle is judged by its aggregate (hideDownEdges).
   */
  const edgeIsVisible = useCallback(
    (edge: MapEdge) => {
      const filterId = mapTypeFilterFor(edge.type);
      if (filterId && hiddenTypes.has(filterId)) return false;
      return true;
    },
    [hiddenTypes],
  );

  const elements = useMemo<ElementDefinition[]>(() => {
    const els: ElementDefinition[] = [];
    // Only the edges that survive the filter count as "linked": an external
    // tunnel peer must disappear when tunnel edges are hidden.
    const kindVisible = edges.filter(
      (edge) => linkFilter === 'all' || edge.kind === linkFilter,
    );
    const visibleEdges = kindVisible.filter(edgeIsVisible);
    // Collapse parallel tunnels AND parallel direct links between the same
    // device pair into one click-to-expand bundle, like the classic map.
    const drawnEdges = hideDownEdges(bundleEdges(visibleEdges, groupTunnels), hideDown);
    const linked = new Set<string>();
    for (const edge of drawnEdges) {
      linked.add(edge.source);
      linked.add(edge.target);
    }
    if (showSites) {
      for (const site of sites) {
        if (!nodes.some((node) => node.siteId === site.id)) continue;
        els.push({
          data: { id: `site-${site.id}`, label: stripBidiControls(site.name), kind: 'site' },
          grabbable: false,
        });
      }
    }
    for (const node of nodes) {
      // An external node (a remote peer, the Internet cloud) exists only
      // because a link ends on it: when every such link is filtered out - by
      // kind, by type or by "Hide DOWN" - the node goes too, or it would sit
      // on the map as an orphan.
      if (node.kind === 'external' && !linked.has(node.id)) continue;
      const parent = showSites && node.siteId ? `site-${node.siteId}` : undefined;
      const ring = severityRing(undefined);
      els.push({
        data: {
          id: `dev-${node.id}`,
          label: nodeLabel(node),
          kind: node.kind,
          siteId: node.siteId ?? null,
          status: node.status,
          colour: linkColour(node.status, palette),
          ring: ring.colour,
          ringWidth: ring.width,
          ip: node.ip,
          deviceId: node.deviceId,
          parent,
        },
      });
    }
    for (const edge of drawnEdges) {
      els.push({
        data: {
          id: edge.bundle ? edge.id : `edge-${edge.id}`,
          source: `dev-${edge.source}`,
          target: `dev-${edge.target}`,
          label: stripBidiControls(edge.label),
          kind: edge.kind,
          // The STATUS is the particle layer's filter: only an UP edge carries
          // traffic dots. Without it on the element the animation never ran.
          status: edge.status,
          type: edge.type,
          // Stale is amber, not grey: aging evidence is not "never known".
          colour: isStaleLink(edge.status) ? colours.warn : linkColour(edge.status, palette),
          dashed: edge.inferred || isStaleLink(edge.status) ? true : undefined,
          connectionId: edge.connectionId,
          bundleKey: edge.bundle ? edge.id : undefined,
          members: edge.members?.join(','),
        },
        classes: edge.bundle ? 'bundle' : edge.sublane ? 'sublane' : undefined,
      });
    }
    return els;
  }, [
    sites,
    nodes,
    edges,
    showSites,
    linkFilter,
    groupTunnels,
    palette,
    colours.warn,
    edgeIsVisible,
    hideDown,
  ]);

  const nodeById = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  // The graph lives for the component's lifetime, so its event handlers read
  // current props through refs instead of being torn down on every change.
  const nodeByIdRef = useRef(nodeById);
  const handlersRef = useRef({
    onSelectDevice,
    onOpenDeviceAlerts,
    onSelectConnection,
    onSelectOffnet,
  });
  useEffect(() => {
    nodeByIdRef.current = nodeById;
  }, [nodeById]);
  useEffect(() => {
    handlersRef.current = { onSelectDevice, onOpenDeviceAlerts, onSelectConnection, onSelectOffnet };
  }, [onSelectDevice, onOpenDeviceAlerts, onSelectConnection, onSelectOffnet]);

  // Create the graph exactly once. Elements are reconciled by the next effect.
  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const cy = cytoscape({
      container: host,
      elements: [],
      style: mapStyle(coloursRef.current),
      layout: { name: 'preset' } as never,
      wheelSensitivity: 0.2,
      minZoom: 0.15,
      maxZoom: 3,
    });

    const container = cy.container();

    // Collapsing hides the carrier, so the bundle itself can no longer be
    // hit-tested: collapse on background tap / Escape like the classic map.
    const collapseBundles = () => {
      const open = cy.edges('.bundle.expanded');
      open.forEach((bundle) => {
        bundle.removeClass('expanded');
        for (const id of bundleMemberIds(bundle)) cy.getElementById(id).removeClass('shown');
      });
      expandedRef.current.clear();
      if (container) container.style.cursor = 'default';
      // The operator spread a bundle out to read it; closing it brings the
      // whole map back into view, as the classic map does. Only when
      // something really closed - a plain background tap must not move the
      // viewport.
      if (open.nonempty()) cy.fit(undefined, 40);
    };

    // The device an off-net line belongs to (its source node).
    const offnetDeviceId = (edge: EdgeSingular): number => {
      const node = nodeByIdRef.current.get(edge.source().id().slice('dev-'.length));
      return node?.deviceId ?? 0;
    };

    cy.on('tap', 'node', (event) => {
      const data = event.target.data();
      if (data.kind === 'site') return;
      const node = nodeByIdRef.current.get(String(data.id).replace(/^dev-/, ''));
      if (node) {
        setSelected(node);
        if (node.deviceId) {
          // Two targets on one device, as the classic map had: the "VPN
          // up/total" line (the label's last line) opens the tunnel panel in
          // place; the device itself goes straight to its open alerts.
          const target = event.target as NodeSingular;
          const box = target.boundingBox({
            includeNodes: false,
            includeEdges: false,
            includeLabels: true,
            includeOverlays: false,
          });
          const lines = String(data.label ?? '').split('\n').length;
          const where = deviceTapTarget(
            event.position.y,
            box.h > 0 ? { top: box.y1, bottom: box.y2, lines } : null,
            (node.vpnTotal ?? 0) > 0,
          );
          const { onSelectDevice: openTunnels, onOpenDeviceAlerts: openAlerts } =
            handlersRef.current;
          if (where === 'tunnels' && openTunnels) {
            leaveFullscreenRef.current();
            openTunnels(node.deviceId);
            return;
          }
          if (openAlerts) {
            leaveFullscreenRef.current();
            openAlerts(node.deviceId);
            return;
          }
          if (openTunnels) {
            leaveFullscreenRef.current();
            openTunnels(node.deviceId);
            return;
          }
        }
        // The Internet cloud: with a single "N connected" line there is only
        // one list it can mean, so the cloud opens it too.
        if (node.id === OFFNET_CLOUD_ID && handlersRef.current.onSelectOffnet) {
          const lines = (event.target as NodeSingular).connectedEdges('[type = "offnet"]');
          if (lines.length === 1) {
            const deviceId = offnetDeviceId(lines.first() as EdgeSingular);
            if (deviceId) {
              leaveFullscreenRef.current();
              handlersRef.current.onSelectOffnet(deviceId);
            }
          }
        }
      }
    });
    cy.on('tap', 'edge', (event) => {
      const data = event.target.data();
      const bundleKey = String(data.bundleKey ?? '');
      if (bundleKey) {
        expandedRef.current.add(bundleKey);
        event.target.addClass('expanded');
        for (const id of String(data.members ?? '')
          .split(',')
          .filter(Boolean)) {
          cy.getElementById(id).addClass('shown');
        }
        // The mouseout never fires for an edge that just became hidden.
        if (container) container.style.cursor = 'default';
        return;
      }
      const connectionId = Number(data.connectionId);
      if (Number.isFinite(connectionId) && connectionId > 0 && handlersRef.current.onSelectConnection) {
        leaveFullscreenRef.current();
        handlersRef.current.onSelectConnection(connectionId);
        return;
      }
      // The "N connected" line: the peers it stands for are one click away.
      if (data.type === 'offnet' && handlersRef.current.onSelectOffnet) {
        const deviceId = offnetDeviceId(event.target as EdgeSingular);
        if (deviceId) {
          leaveFullscreenRef.current();
          handlersRef.current.onSelectOffnet(deviceId);
        }
        return;
      }
      // A tunnel line has no connection row of its own: open the tunnel
      // inventory of the device it leaves from.
      if (data.kind === 'tunnel' && handlersRef.current.onSelectDevice) {
        const deviceId = offnetDeviceId(event.target as EdgeSingular);
        if (deviceId) {
          leaveFullscreenRef.current();
          handlersRef.current.onSelectDevice(deviceId);
        }
      }
    });
    cy.on('tap', (event) => {
      if (event.target === cy) {
        setSelected(null);
        collapseBundles();
      }
    });

    // Bundles and connection links are controls, so signal them with a pointer.
    const interactiveEdge = (target: { data: () => Record<string, unknown> }) => {
      const data = target.data();
      return Boolean(data.bundleKey) || Number(data.connectionId) > 0 || data.kind === 'tunnel';
    };
    cy.on('mouseover', 'edge', (event) => {
      if (container && interactiveEdge(event.target)) container.style.cursor = 'pointer';
    });
    cy.on('mouseout', 'edge', () => {
      if (container) container.style.cursor = 'default';
    });

    // A moved node is the only "unsaved layout" signal: data refreshes and
    // filter toggles do not count.
    cy.on('dragfree', 'node', (event) => {
      const node = event.target as NodeSingular;
      if (node.data('kind') === 'site') return;
      const { x, y } = node.position();
      sessionPositionsRef.current[node.id()] = { x, y };
      setDirty(true);
    });

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      // Don't collapse while the user is dismissing/typing in a form control
      // (a command palette, a drawer input, a native select).
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName))
      ) {
        return;
      }
      // A dialog or drawer on top owns Escape: closing it must not also
      // rearrange the map behind it.
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      collapseBundles();
    };
    document.addEventListener('keydown', onKeyDown);

    cyRef.current = cy;
    setCyCore(cy);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      cy.destroy();
      cyRef.current = null;
      setCyCore(null);
    };
  }, []);

  // Data changes reconcile in place — no destroy, no re-layout, no viewport jump.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    laidOutRef.current = syncElements(cy, elements, {
      saved: savedPositionsRef.current,
      session: sessionPositionsRef.current,
      expandedKeys: expandedRef.current,
      laidOut: laidOutRef.current,
    });
    // Re-apply the focus to whatever the reconcile added, and fit to it ONCE:
    // the first time its target is on a laid-out map. A deep link can arrive
    // before the devices have, so the fit waits here rather than being lost;
    // a later poll finds the token already fitted and leaves the viewport be.
    const target = applyMapFocus(cy, focus ?? null);
    const token = focus ? `${focus.kind}:${focus.id}` : '';
    if (!token) {
      fittedFocusRef.current = '';
    } else if (target.nonempty() && laidOutRef.current && fittedFocusRef.current !== token) {
      fittedFocusRef.current = token;
      cy.fit(target.union(target.nodes().parent()), 90);
    }
  }, [elements, focus]);

  // Alert rings are data updates, not elements: changing severity must not
  // rebuild the graph (that would reset pan/zoom every poll).
  useEffect(() => {
    // Defer a frame: ThemeProvider applies data-theme in its own effect, so the
    // CSS variables would otherwise still hold the previous theme's colours.
    const frame = requestAnimationFrame(() => {
      const cy = cyRef.current;
      // Resolve the colours first, so the stylesheet below and the elements
      // (which carry the link colours) agree.
      const resolved = readMapColours();
      coloursRef.current = resolved;
      setColours(resolved);
      if (!cy) return;
      // The STYLESHEET is re-applied, not the graph: rebuilding the graph
      // would reset the pan and zoom on every theme toggle.
      cy.style(mapStyle(resolved));
      cy.nodes().forEach((node) => {
        const data = node.data();
        if (data.kind === 'site') return;
        const id = Number(data.deviceId);
        const ring = severityRing(
          Number.isFinite(id) ? severityByDevice?.get(id) : undefined,
          resolved,
        );
        node.data('ring', ring.colour);
        node.data('ringWidth', ring.width);
      });
    });
    return () => cancelAnimationFrame(frame);
  }, [severityByDevice, severitySignature, elements, theme]);

  const zoom = (factor: number) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: 200, y: 200 } });
  };

  const saveLayout = () => {
    const cy = cyRef.current;
    if (!cy) return;
    // Merge with what is stored: a node hidden by the current link filter must
    // not lose its saved position because it is not in the graph right now.
    const positions = { ...savedPositionsRef.current, ...snapshotPositions(cy) };
    savedPositionsRef.current = positions;
    sessionPositionsRef.current = { ...sessionPositionsRef.current, ...snapshotPositions(cy) };
    try {
      window.localStorage.setItem(LAYOUT_STORAGE, JSON.stringify(positions));
    } catch {
      // Storage can be unavailable (private mode/quota); the in-session
      // positions still hold until the page is reloaded.
    }
    setDirty(false);
  };

  const resetLayout = () => {
    savedPositionsRef.current = {};
    sessionPositionsRef.current = {};
    try {
      window.localStorage.removeItem(LAYOUT_STORAGE);
    } catch {
      // Nothing persisted: reset is already the desired state.
    }
    setDirty(false);
    setResetOpen(false);
    const cy = cyRef.current;
    if (!cy) return;
    laidOutRef.current = true;
    cy.layout(FCOSE_LAYOUT as never).run();
    cy.fit(undefined, 40);
  };

  // Fullscreen. The map CARD goes fullscreen (as in the legacy console), and
  // the graph is resized and re-fitted afterwards: Cytoscape keeps the canvas
  // size it was created with, so without the resize the fullscreen map shows
  // a small graph in the middle of a large card.
  const toggleFullscreen = useCallback(() => {
    const card = cardRef.current;
    if (!card) return;
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
      return;
    }
    card.requestFullscreen?.().catch(() => {});
  }, []);

  // Dialogs and drawers are portalled to <body>, which is OUTSIDE the
  // fullscreen card: the browser would not paint them, while they still trap
  // focus and block the pointer - the map would look frozen. So anything that
  // opens one leaves fullscreen first.
  const leaveFullscreen = useCallback(() => {
    if (document.fullscreenElement && document.fullscreenElement === cardRef.current) {
      document.exitFullscreen().catch(() => {});
    }
  }, []);
  const leaveFullscreenRef = useRef(leaveFullscreen);

  useEffect(() => {
    let timer = 0;
    const onChange = () => {
      // Only the CARD counts: another element in fullscreen is not this map.
      setIsFullscreen(
        Boolean(document.fullscreenElement) && document.fullscreenElement === cardRef.current,
      );
      // The graph has to be resized AFTER the browser has laid the card out.
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.resize();
        cy.fit(undefined, 40);
      }, 200);
    };
    document.addEventListener('fullscreenchange', onChange);
    return () => {
      document.removeEventListener('fullscreenchange', onChange);
      if (timer) window.clearTimeout(timer);
    };
  }, []);

  return (
    <div
      ref={cardRef}
      className={cn(
        'rounded-xl border border-border bg-bg-card overflow-hidden',
        // In fullscreen the card is a column and the graph takes what the
        // toolbar (which wraps on a narrow screen) leaves.
        isFullscreen && 'flex h-full flex-col rounded-none',
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg-panel/40 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-0.5 rounded border border-border bg-bg-panel p-0.5">
            {(
              [
                { id: 'all', label: 'All links' },
                { id: 'connection', label: 'Connections' },
                { id: 'tunnel', label: 'Tunnels' },
              ] as const
            ).map((option) => (
              <button
                key={option.id}
                type="button"
                aria-pressed={linkFilter === option.id}
                onClick={() => setLinkFilter(option.id)}
                className={cn(
                  'rounded px-2 py-1 text-[10px] font-semibold uppercase',
                  linkFilter === option.id
                    ? 'bg-bg-card text-text shadow-xs'
                    : 'text-text-dim hover:text-text',
                )}
              >
                {option.label}
              </button>
            ))}
          </div>
          {/*
            The per-TYPE filters. The list is the connection types the server
            accepts (the same allowlist the connection editor offers), grouped
            the way the legacy console groups them: the four physical /
            same-site types share one "Direct" button.
          */}
          <div
            className="flex flex-wrap items-center gap-0.5 rounded border border-border bg-bg-panel p-0.5"
            role="group"
            aria-label="Filter links by type"
          >
            <button
              type="button"
              aria-pressed={hiddenTypes.size === 0}
              onClick={() => setHiddenTypes(new Set())}
              title="Show every link type"
              className={cn(
                'rounded px-2 py-1 text-[10px] font-semibold uppercase',
                hiddenTypes.size === 0
                  ? 'bg-bg-card text-text shadow-xs'
                  : 'text-text-faint hover:text-text-dim',
              )}
            >
              All
            </button>
            {MAP_TYPE_FILTERS.map((filter) => {
              const on = !hiddenTypes.has(filter.id);
              return (
                <button
                  key={filter.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => toggleType(filter.id)}
                  title={
                    on
                      ? `Hide ${filter.label} links`
                      : `Show ${filter.label} links`
                  }
                  className={cn(
                    'rounded px-2 py-1 text-[10px] font-semibold uppercase',
                    on
                      ? 'bg-bg-card text-text shadow-xs'
                      : 'text-text-faint line-through hover:text-text-dim',
                  )}
                >
                  {filter.label}
                </button>
              );
            })}
          </div>
          <label className="inline-flex items-center gap-1.5 text-[11px] text-text-dim">
            <input
              type="checkbox"
              checked={showSites}
              onChange={(e) => setShowSites(e.target.checked)}
            />
            Site groups
          </label>
          <label
            className="inline-flex items-center gap-1.5 text-[11px] text-text-dim"
            title="Collapse parallel tunnels and links per device pair; click a bundle to expand it, background or Esc to collapse"
          >
            <input
              type="checkbox"
              checked={groupTunnels}
              onChange={(e) => setGroupTunnels(e.target.checked)}
            />
            Bundle links
          </label>
          <label
            className="inline-flex items-center gap-1.5 text-[11px] text-text-dim"
            title="Do not draw the links that are down. A bundle is judged as a whole: it is hidden when it is down and none of its links is up."
          >
            <input
              type="checkbox"
              checked={hideDown}
              onChange={(e) => setHideDown(e.target.checked)}
            />
            Hide DOWN
          </label>
          {focus && (
            <button
              type="button"
              onClick={onClearFocus}
              title="Show the whole map again"
              className="inline-flex items-center gap-1 rounded border border-accent/40 bg-accent/10 px-2 py-1 text-[10px] font-semibold uppercase text-accent-text transition-colors hover:bg-accent/20"
            >
              <X className="h-3 w-3" />
              Clear focus
            </button>
          )}
          <span className="mx-1 hidden h-4 w-px bg-border sm:inline-block" />
          <button
            type="button"
            onClick={saveLayout}
            disabled={!dirty}
            title="Store the current node positions in this browser"
            className={cn(
              'inline-flex items-center gap-1 rounded border px-2 py-1 text-[10px] font-semibold uppercase transition-colors',
              dirty
                ? 'border-accent/40 bg-accent/10 text-accent-text hover:bg-accent/20'
                : 'border-border bg-bg-panel text-text-faint',
            )}
          >
            <Save className="h-3 w-3" />
            Save layout
            {dirty && <span className="h-1.5 w-1.5 rounded-full bg-accent" />}
          </button>
          <button
            type="button"
            onClick={() => {
              leaveFullscreen();
              setResetOpen(true);
            }}
            title="Discard saved positions and restore the automatic layout"
            className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim transition-colors hover:text-text"
          >
            <RotateCcw className="h-3 w-3" />
            Reset layout
          </button>
        </div>

        <div className="flex items-center gap-1">
          <Button  variant="icon"
            type="button"
            aria-label="Zoom in"
            onClick={() => zoom(1.25)}
            
          >
            <Plus className="h-3.5 w-3.5" />
          </Button>
          <Button  variant="icon"
            type="button"
            aria-label="Zoom out"
            onClick={() => zoom(0.8)}
            
          >
            <Minus className="h-3.5 w-3.5" />
          </Button>
          <Button  variant="icon"
            type="button"
            aria-label="Fit to view"
            onClick={() => cyRef.current?.fit(undefined, 40)}
            
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </Button>
          <button
            type="button"
            onClick={toggleFullscreen}
            aria-pressed={isFullscreen}
            title={isFullscreen ? 'Leave the fullscreen map' : 'Show the map fullscreen'}
            className="inline-flex items-center gap-1 rounded border border-border bg-bg-panel px-2 py-1 text-[10px] font-semibold uppercase text-text-dim transition-colors hover:text-text"
          >
            <Maximize2 className="h-3 w-3" />
            {isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
          </button>
        </div>
      </div>

      <div className={cn('relative', isFullscreen && 'min-h-0 flex-1')}>
        <div ref={hostRef} className={cn('w-full', isFullscreen ? 'h-full' : 'h-[520px]')} />
        {/*
          * The traffic particles. They layer a canvas over the graph, so they
          * are mounted as a sibling of the Cytoscape host rather than inside
          * it - Cytoscape owns its own container.
          */}
        <TopologyParticles cy={cyCore} hostRef={hostRef} />
        {nodes.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-text-dim">
            No devices to draw yet.
          </div>
        )}

        <div className="pointer-events-none absolute bottom-2 left-2 z-10 flex flex-wrap gap-x-3 gap-y-1 rounded border border-border bg-bg-card/90 px-2 py-1.5">
          {(
            [
              { label: 'Up / online', colour: colours.up },
              { label: 'Down / offline', colour: colours.down },
              { label: 'Unknown', colour: colours.unknown },
            ]
          ).map((item) => (
            <span key={item.label} className="flex items-center gap-1 text-[10px] text-text-dim">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ backgroundColor: item.colour }}
              />
              {item.label}
            </span>
          ))}
          <span className="flex items-center gap-1 text-[10px] text-text-dim">
            <span className="inline-block h-0 w-4 border-t border-dashed border-text-faint" />
            tunnel / ARP-inferred
          </span>
          <span className="flex items-center gap-1 text-[10px] text-text-dim">
            <span className="inline-block h-0 w-4 border-t border-dashed border-sig-warn" />
            stale evidence
          </span>
          <span className="flex items-center gap-1 text-[10px] text-text-dim">
            <span className="inline-block h-2 w-2 rounded-full border-2 border-sig-crit" />
            critical alert
          </span>
          <span className="flex items-center gap-1 text-[10px] text-text-dim">
            <span className="inline-block h-2 w-2 rounded-full border-2 border-sig-warn" />
            warning alert
          </span>
          <span className="text-[10px] italic text-text-faint">
            drag nodes to arrange · click a bundle to expand · click a device for its open alerts ·
            click its “VPN” line or an “N connected” line for its tunnels
          </span>
        </div>
      </div>

      {selected && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-2">
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span className="font-semibold text-text">{selected.label}</span>
            <span
              className={cn(
                'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
                selected.kind === 'external'
                  ? 'bg-bg-panel text-text-faint'
                  : 'bg-accent/15 text-accent-text',
              )}
            >
              {selected.kind}
            </span>
            {selected.siteName && <span className="text-text-dim">{selected.siteName}</span>}
            {selected.ip && <span className="font-mono text-text-faint">{selected.ip}</span>}
            <span className="font-mono text-text-dim">{selected.status || 'unknown'}</span>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={resetOpen}
        onOpenChange={setResetOpen}
        title="Reset the map layout?"
        description="This discards the positions saved in this browser and restores the automatic layout. Nodes you moved in this session will also be moved back."
        confirmLabel="Reset layout"
        destructive
        onConfirm={resetLayout}
      />
    </div>
  );
}
