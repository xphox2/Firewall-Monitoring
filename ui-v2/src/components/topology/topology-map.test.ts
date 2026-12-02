import { describe, expect, it } from 'vitest';
import cytoscape, { type ElementDefinition } from 'cytoscape';
import { applyMapFocus, nodeLabel, syncElements, type SyncState } from './topology-map';

function state(over: Partial<SyncState> = {}): SyncState {
  return {
    saved: {},
    session: {},
    expandedKeys: new Set<string>(),
    laidOut: false,
    ...over,
  };
}

function node(id: string, over: Record<string, unknown> = {}): ElementDefinition {
  return {
    data: {
      id,
      kind: 'device',
      label: id,
      status: 'up',
      colour: '#4ade80',
      ring: '#3b4654',
      ringWidth: 2,
      ...over,
    },
  };
}

function edge(
  id: string,
  source: string,
  target: string,
  over: Record<string, unknown> = {},
  classes?: string,
): ElementDefinition {
  return {
    data: {
      id,
      source,
      target,
      kind: 'tunnel',
      label: id,
      colour: '#4ade80',
      ...over,
    },
    classes,
  };
}

describe('syncElements', () => {
  it('applies saved positions on the first sync instead of laying out', () => {
    const cy = cytoscape({ headless: true });
    const laidOut = syncElements(cy, [node('dev-a'), node('dev-b')], state({
      saved: { 'dev-a': { x: 10, y: 20 }, 'dev-b': { x: 40, y: 60 } },
    }));
    expect(laidOut).toBe(true);
    expect(cy.getElementById('dev-a').position()).toEqual({ x: 10, y: 20 });
    expect(cy.getElementById('dev-b').position()).toEqual({ x: 40, y: 60 });
    cy.destroy();
  });

  it('updates data on a poll without moving a node the operator dragged', () => {
    const cy = cytoscape({ headless: true });
    const initial = [node('dev-a'), node('dev-b'), edge('edge-1', 'dev-a', 'dev-b')];
    const first = state({ saved: { 'dev-a': { x: 10, y: 20 }, 'dev-b': { x: 80, y: 90 } } });
    syncElements(cy, initial, first);
    cy.getElementById('dev-a').position({ x: 123, y: 45 });

    const polled = [
      node('dev-a', { status: 'down', label: 'A renamed' }),
      node('dev-b'),
      edge('edge-1', 'dev-a', 'dev-b', { status: 'down' }),
    ];
    const laidOut = syncElements(cy, polled, { ...first, laidOut: true });

    expect(laidOut).toBe(true);
    expect(cy.getElementById('dev-a').position()).toEqual({ x: 123, y: 45 });
    expect(cy.getElementById('dev-a').data('label')).toBe('A renamed');
    expect(cy.getElementById('edge-1').data('status')).toBe('down');
    cy.destroy();
  });

  it('detaches children before removing a site compound and keeps their positions', () => {
    const cy = cytoscape({ headless: true });
    const asSite = [
      { data: { id: 'site-1', kind: 'site', label: 'Site' }, grabbable: false },
      node('dev-a', { parent: 'site-1' }),
    ];
    const first = state({ saved: { 'dev-a': { x: 30, y: 40 } } });
    syncElements(cy, asSite, first);
    expect(cy.getElementById('dev-a').parent().first().id()).toBe('site-1');

    syncElements(cy, [node('dev-a')], { ...first, laidOut: true });

    const device = cy.getElementById('dev-a');
    expect(device.nonempty()).toBe(true);
    expect(device.parent().nonempty()).toBe(false);
    expect(device.position()).toEqual({ x: 30, y: 40 });
    cy.destroy();
  });

  it('moves an existing edge when its endpoints are re-assigned', () => {
    const cy = cytoscape({ headless: true });
    const first = state({
      saved: {
        'dev-a': { x: 0, y: 0 },
        'dev-b': { x: 50, y: 0 },
        'dev-c': { x: 0, y: 50 },
      },
    });
    syncElements(cy, [node('dev-a'), node('dev-b'), edge('edge-1', 'dev-a', 'dev-b')], first);
    expect(cy.getElementById('edge-1').target().id()).toBe('dev-b');

    syncElements(
      cy,
      [node('dev-a'), node('dev-b'), node('dev-c'), edge('edge-1', 'dev-a', 'dev-c')],
      { ...first, laidOut: true },
    );

    const moved = cy.getElementById('edge-1');
    expect(moved.source().id()).toBe('dev-a');
    expect(moved.target().id()).toBe('dev-c');
    cy.destroy();
  });

  it('keeps an expanded bundle open across reconciles and shows new members', () => {
    const cy = cytoscape({ headless: true });
    const first = state({
      saved: {
        'dev-a': { x: 0, y: 0 },
        'dev-b': { x: 100, y: 0 },
      },
      expandedKeys: new Set(['bundle-tunnel|dev-a|dev-b']),
    });
    const bundle = (members: string): ElementDefinition => ({
      data: {
        id: 'bundle-tunnel|dev-a|dev-b',
        source: 'dev-a',
        target: 'dev-b',
        kind: 'tunnel',
        label: '2 tunnels',
        colour: '#4ade80',
        bundleKey: 'bundle-tunnel|dev-a|dev-b',
        members,
      },
      classes: 'bundle',
    });
    syncElements(
      cy,
      [
        node('dev-a'),
        node('dev-b'),
        bundle('edge-1,edge-2'),
        edge('edge-1', 'dev-a', 'dev-b', {}, 'sublane'),
        edge('edge-2', 'dev-a', 'dev-b', {}, 'sublane'),
      ],
      first,
    );
    expect(cy.getElementById('bundle-tunnel|dev-a|dev-b').hasClass('expanded')).toBe(true);
    expect(cy.getElementById('edge-1').hasClass('shown')).toBe(true);

    // A poll adds a third member; the open bundle must reveal it too.
    syncElements(
      cy,
      [
        node('dev-a'),
        node('dev-b'),
        bundle('edge-1,edge-2,edge-3'),
        edge('edge-1', 'dev-a', 'dev-b', {}, 'sublane'),
        edge('edge-2', 'dev-a', 'dev-b', {}, 'sublane'),
        edge('edge-3', 'dev-a', 'dev-b', {}, 'sublane'),
      ],
      { ...first, laidOut: true },
    );
    expect(cy.getElementById('edge-3').hasClass('shown')).toBe(true);
    cy.destroy();
  });

  it('unhides the last member when a group shrinks below two', () => {
    const cy = cytoscape({ headless: true });
    const first = state({ saved: { 'dev-a': { x: 0, y: 0 }, 'dev-b': { x: 100, y: 0 } } });
    syncElements(
      cy,
      [
        node('dev-a'),
        node('dev-b'),
        edge('edge-1', 'dev-a', 'dev-b', {}, 'sublane'),
        edge('edge-2', 'dev-a', 'dev-b', {}, 'sublane'),
      ],
      first,
    );
    expect(cy.getElementById('edge-1').hasClass('sublane')).toBe(true);

    syncElements(
      cy,
      [node('dev-a'), node('dev-b'), edge('edge-1', 'dev-a', 'dev-b')],
      { ...first, laidOut: true },
    );
    const last = cy.getElementById('edge-1');
    expect(last.nonempty()).toBe(true);
    expect(last.hasClass('sublane')).toBe(false);
    expect(last.hasClass('shown')).toBe(false);
    cy.destroy();
  });
});

describe('applyMapFocus', () => {
  function graph() {
    const cy = cytoscape({ headless: true });
    syncElements(
      cy,
      [
        { data: { id: 'site-1', kind: 'site', label: 'HQ' } },
        node('dev-1', { siteId: 1, parent: 'site-1' }),
        node('dev-2', { siteId: 1, parent: 'site-1' }),
        node('dev-3', { siteId: 2 }),
        node('dev-4', { siteId: null }),
        node('dev-cloud', { kind: 'external' }),
        edge('edge-12', 'dev-1', 'dev-2'),
        edge('edge-13', 'dev-1', 'dev-3'),
        edge('edge-34', 'dev-3', 'dev-4'),
      ],
      state({ saved: { 'dev-1': { x: 0, y: 0 }, 'dev-2': { x: 50, y: 0 }, 'dev-3': { x: 100, y: 0 }, 'dev-4': { x: 150, y: 0 }, 'dev-cloud': { x: 200, y: 0 } } }),
    );
    return cy;
  }
  const dimmed = (cy: cytoscape.Core) => cy.elements('.dimmed').map((el) => el.id()).sort();

  it('rings a device and keeps its links and its site in view', () => {
    const cy = graph();
    const target = applyMapFocus(cy, { kind: 'device', id: '3' });
    expect(target.map((el) => el.id())).toEqual(['dev-3']);
    expect(cy.getElementById('dev-3').hasClass('focused')).toBe(true);
    // Its two links stay lit; everything else steps back.
    expect(dimmed(cy)).toEqual(['dev-1', 'dev-2', 'dev-4', 'dev-cloud', 'edge-12', 'site-1']);
    cy.destroy();
  });

  it('focuses a site: its devices, the compound and their links', () => {
    const cy = graph();
    const target = applyMapFocus(cy, { kind: 'site', id: '1' });
    expect(target.map((el) => el.id()).sort()).toEqual(['dev-1', 'dev-2', 'site-1']);
    expect(dimmed(cy)).toEqual(['dev-3', 'dev-4', 'dev-cloud', 'edge-34']);
    cy.destroy();
  });

  it('focuses the devices that belong to no site, never an external node', () => {
    const cy = graph();
    const target = applyMapFocus(cy, { kind: 'site', id: 'unassigned' });
    expect(target.map((el) => el.id())).toEqual(['dev-4']);
    cy.destroy();
  });

  it('dims nothing for a target that is not on the map, so the caller can retry', () => {
    const cy = graph();
    const target = applyMapFocus(cy, { kind: 'device', id: '99' });
    expect(target.empty()).toBe(true);
    expect(dimmed(cy)).toEqual([]);
    cy.destroy();
  });

  it('clears the focus without touching the viewport or the positions', () => {
    const cy = graph();
    applyMapFocus(cy, { kind: 'device', id: '3' });
    const pan = { ...cy.pan() };
    const zoom = cy.zoom();
    const position = { ...cy.getElementById('dev-3').position() };
    applyMapFocus(cy, null);
    expect(dimmed(cy)).toEqual([]);
    expect(cy.elements('.focused').length).toBe(0);
    expect(cy.pan()).toEqual(pan);
    expect(cy.zoom()).toBe(zoom);
    expect(cy.getElementById('dev-3').position()).toEqual(position);
    cy.destroy();
  });

  it('keeps the focus across a poll: a reconcile does not strip the classes', () => {
    const cy = graph();
    applyMapFocus(cy, { kind: 'device', id: '3' });
    syncElements(cy, [
      { data: { id: 'site-1', kind: 'site', label: 'HQ' } },
      node('dev-1', { siteId: 1, parent: 'site-1', status: 'down' }),
      node('dev-2', { siteId: 1, parent: 'site-1' }),
      node('dev-3', { siteId: 2 }),
      node('dev-4', { siteId: null }),
      node('dev-cloud', { kind: 'external' }),
      edge('edge-12', 'dev-1', 'dev-2'),
      edge('edge-13', 'dev-1', 'dev-3'),
      edge('edge-34', 'dev-3', 'dev-4'),
    ], state({ laidOut: true }));
    expect(cy.getElementById('dev-3').hasClass('focused')).toBe(true);
    expect(cy.getElementById('dev-2').hasClass('dimmed')).toBe(true);
    cy.destroy();
  });
});

describe('nodeLabel', () => {
  it('stacks the name, the address and the VPN health under a device', () => {
    expect(
      nodeLabel({ id: '1', label: 'edge-fw', kind: 'device', ip: '192.0.2.1', vpnUp: 2, vpnTotal: 3 }),
    ).toBe('edge-fw\n192.0.2.1\nVPN 2/3');
  });

  it('leaves out what a device does not have', () => {
    expect(nodeLabel({ id: '1', label: 'edge-fw', kind: 'device', vpnUp: 0, vpnTotal: 0 })).toBe('edge-fw');
  });

  it('truncates a long name and never decorates an external node', () => {
    const long = nodeLabel({ id: '1', label: 'a-very-long-device-name-indeed', kind: 'device' });
    expect(long).toHaveLength(22);
    expect(long.endsWith('…')).toBe(true);
    expect(nodeLabel({ id: 'x', label: 'Internet', kind: 'external', ip: '198.51.100.1' })).toBe('Internet');
  });
});
