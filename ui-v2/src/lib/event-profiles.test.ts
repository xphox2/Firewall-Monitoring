import { describe, expect, it } from 'vitest';
import {
  assignmentMoveQuestion,
  buildTogglePayload,
  entityAlertConfigPath,
  dirtyToggleCount,
  familyCounts,
  groupTypes,
  matrixFromToggles,
  matrixRowHint,
  setFamilyMode,
  toggleCollapsedFamily,
  type AlertTypeInfo,
} from './event-profiles';

const TYPES: AlertTypeInfo[] = [
  { type: 'CPU_HIGH', family: 'Metrics', description: 'CPU high' },
  { type: 'MEMORY_HIGH', family: 'Metrics', description: 'Memory high' },
  { type: 'LINK_DOWN', family: 'Availability', description: 'Link down' },
];

describe('matrixFromToggles', () => {
  it('maps true→on, false→off and absence→inherit', () => {
    const matrix = matrixFromToggles(TYPES, [
      { alert_type: 'CPU_HIGH', enabled: true },
      { alert_type: 'MEMORY_HIGH', enabled: false },
    ]);
    expect(matrix.get('CPU_HIGH')).toBe('on');
    expect(matrix.get('MEMORY_HIGH')).toBe('off');
    expect(matrix.get('LINK_DOWN')).toBe('inherit');
  });
});

describe('buildTogglePayload', () => {
  it('sends only on/off rows and omits inherit', () => {
    const matrix = matrixFromToggles(TYPES, [
      { alert_type: 'CPU_HIGH', enabled: true },
      { alert_type: 'MEMORY_HIGH', enabled: false },
    ]);
    expect(buildTogglePayload(TYPES, matrix)).toEqual({
      toggles: [
        { alert_type: 'CPU_HIGH', enabled: true },
        { alert_type: 'MEMORY_HIGH', enabled: false },
      ],
    });
  });

  it('round-trips an all-inherit matrix to an empty set', () => {
    const matrix = matrixFromToggles(TYPES, []);
    expect(buildTogglePayload(TYPES, matrix)).toEqual({ toggles: [] });
  });
});

describe('grouping and counts', () => {
  it('groups by family in registry order', () => {
    expect(groupTypes(TYPES).map((g) => g.family)).toEqual(['Metrics', 'Availability']);
    expect(groupTypes(TYPES)[0]?.types).toHaveLength(2);
  });

  it('counts each state per family', () => {
    const matrix = matrixFromToggles(TYPES, [{ alert_type: 'CPU_HIGH', enabled: false }]);
    const metrics = groupTypes(TYPES)[0]!;
    expect(familyCounts(metrics.types, matrix)).toEqual({ on: 0, off: 1, inherit: 1 });
  });
});

describe('bulk family actions and dirty tracking', () => {
  it('sets every type in a family', () => {
    const base = matrixFromToggles(TYPES, []);
    const next = setFamilyMode(base, groupTypes(TYPES)[0]!.types, 'off');
    expect(next.get('CPU_HIGH')).toBe('off');
    expect(next.get('MEMORY_HIGH')).toBe('off');
    expect(next.get('LINK_DOWN')).toBe('inherit');
    // Immutable: the original matrix is untouched.
    expect(base.get('CPU_HIGH')).toBe('inherit');
  });

  it('counts changed cells against the baseline', () => {
    const baseline = matrixFromToggles(TYPES, []);
    const edited = new Map(baseline);
    edited.set('CPU_HIGH', 'on');
    edited.set('LINK_DOWN', 'off');
    expect(dirtyToggleCount(TYPES, edited, baseline)).toBe(2);
    expect(dirtyToggleCount(TYPES, baseline, baseline)).toBe(0);
  });
});

describe('assignmentMoveQuestion', () => {
  const target = { id: 3, name: 'Branches' };
  const profiles = [
    { id: 1, name: 'Default' },
    { id: 2, name: 'R&D lab' },
    target,
  ];

  it('asks before moving an entity off a different profile, naming both', () => {
    expect(assignmentMoveQuestion('device', 2, target, profiles)).toEqual({
      title: 'Move device?',
      description: 'This device currently uses profile “R&D lab”. Move it to “Branches”?',
    });
  });

  it('does not ask when the entity has no profile or already has this one', () => {
    expect(assignmentMoveQuestion('site', null, target, profiles)).toBeNull();
    expect(assignmentMoveQuestion('site', undefined, target, profiles)).toBeNull();
    expect(assignmentMoveQuestion('site', 0, target, profiles)).toBeNull();
    expect(assignmentMoveQuestion('site', 3, target, profiles)).toBeNull();
  });

  it('names an unknown current profile by its id', () => {
    expect(assignmentMoveQuestion('site', 9, target, null)?.description).toBe(
      'This site currently uses profile “#9”. Move it to “Branches”?',
    );
  });

  it('reads the current profile from the entity alert config', () => {
    expect(entityAlertConfigPath('site', 4)).toBe('/admin/api/sites/4/alert-config');
    expect(entityAlertConfigPath('device', 7)).toBe('/admin/api/devices/7/alert-config');
  });
});

describe('matrixRowHint', () => {
  it('says a root row with no stored value is On by default', () => {
    expect(matrixRowHint(true, 'inherit')).toBe('On (root default)');
  });

  it('says a lower layer falls through', () => {
    expect(matrixRowHint(false, 'inherit')).toBe('Inherits from the next layer');
  });

  it('names the value a layer overrides, root or not', () => {
    expect(matrixRowHint(true, 'off')).toBe('Overridden here — Off');
    expect(matrixRowHint(false, 'on')).toBe('Overridden here — On');
    expect(matrixRowHint(false, 'off')).toBe('Overridden here — Off');
  });
});

describe('toggleCollapsedFamily', () => {
  it('collapses and expands one family without touching the others', () => {
    const start = new Set(['Metrics']);
    const collapsed = toggleCollapsedFamily(start, 'Availability');
    expect([...collapsed].sort()).toEqual(['Availability', 'Metrics']);
    expect([...toggleCollapsedFamily(collapsed, 'Metrics')]).toEqual(['Availability']);
    // The input is never mutated.
    expect([...start]).toEqual(['Metrics']);
  });
});
