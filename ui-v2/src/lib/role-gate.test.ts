import { describe, expect, it } from 'vitest';
import { roleGate, roleRequirement } from './role-gate';

describe('roleGate', () => {
  it('lets a sufficient role through with no props', () => {
    expect(roleGate('admin', 'admin')).toEqual({ allowed: true, reason: undefined, props: {} });
    expect(roleGate('admin', 'operator').allowed).toBe(true);
    expect(roleGate('operator', 'operator').allowed).toBe(true);
    expect(roleGate('viewer', 'viewer').allowed).toBe(true);
  });

  it('disables the control and names the role', () => {
    const gate = roleGate('viewer', 'operator');
    expect(gate.allowed).toBe(false);
    expect(gate.props).toEqual({ disabled: true, title: 'Requires the operator role' });
    expect(roleGate('operator', 'admin').reason).toBe('Requires the admin role');
  });

  it('refuses an unknown session rather than assuming a role', () => {
    const gate = roleGate(undefined, 'viewer');
    expect(gate.allowed).toBe(false);
    expect(gate.props.disabled).toBe(true);
    expect(gate.reason).toContain('session not loaded');
  });

  it('words the requirement', () => {
    expect(roleRequirement('admin')).toBe('Requires the admin role');
  });
});
