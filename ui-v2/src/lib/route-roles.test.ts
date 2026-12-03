import { describe, expect, it } from 'vitest';
import { ADMIN_ONLY_ROUTES, SELF_SERVICE_ROUTES, requiredRoleFor, routeMatches } from './route-roles';
import { routeGate } from './role-gate';

describe('routeMatches', () => {
  it('matches a concrete id against a :param segment', () => {
    expect(routeMatches('/admin/api/users/:id', '/admin/api/users/7')).toBe(true);
    expect(routeMatches('/admin/api/users/:id', '/admin/api/users/:id')).toBe(true);
  });

  it('needs the same number of segments and the same literal ones', () => {
    expect(routeMatches('/admin/api/users/:id', '/admin/api/users')).toBe(false);
    expect(routeMatches('/admin/api/users/:id/reset-2fa', '/admin/api/users/7/reset-password')).toBe(false);
  });

  it('ignores the query string and a trailing slash', () => {
    expect(routeMatches('/admin/api/purge-jobs', '/admin/api/purge-jobs/?limit=5')).toBe(true);
  });
});

describe('requiredRoleFor', () => {
  it('reads any method on an admin-only route as admin', () => {
    expect(requiredRoleFor('GET', '/admin/api/users')).toBe('admin');
    expect(requiredRoleFor('DELETE', '/admin/api/users/3')).toBe('admin');
    expect(requiredRoleFor('POST', '/admin/api/settings')).toBe('admin');
    expect(requiredRoleFor('PATCH', '/admin/api/threat-intel/feeds/spamhaus')).toBe('admin');
  });

  it('falls to the method default elsewhere', () => {
    expect(requiredRoleFor('GET', '/admin/api/devices')).toBe('viewer');
    expect(requiredRoleFor('POST', '/admin/api/devices')).toBe('operator');
    expect(requiredRoleFor('PUT', '/admin/api/maintenance-windows/4')).toBe('operator');
    expect(requiredRoleFor('post', '/admin/api/alerts/9/acknowledge')).toBe('operator');
  });

  it('lets every role use its own account routes', () => {
    expect(requiredRoleFor('POST', '/admin/api/settings/password')).toBe('viewer');
    expect(requiredRoleFor('DELETE', '/admin/api/passkeys/12')).toBe('viewer');
    expect(requiredRoleFor('PUT', '/admin/api/me/dashboard')).toBe('viewer');
  });

  it('keeps the two lists disjoint and server-shaped', () => {
    for (const route of [...SELF_SERVICE_ROUTES, ...ADMIN_ONLY_ROUTES]) {
      expect(route.startsWith('/admin/api/')).toBe(true);
    }
    const overlap = SELF_SERVICE_ROUTES.filter((route) => ADMIN_ONLY_ROUTES.includes(route));
    expect(overlap).toEqual([]);
  });
});

describe('routeGate', () => {
  it('disables an admin route for an operator and names the role', () => {
    const gate = routeGate('operator', 'DELETE', '/admin/api/users/3');
    expect(gate.allowed).toBe(false);
    expect(gate.props).toEqual({ disabled: true, title: 'Requires the admin role' });
  });

  it('allows an operator route for an operator', () => {
    expect(routeGate('operator', 'POST', '/admin/api/devices').allowed).toBe(true);
    expect(routeGate('viewer', 'POST', '/admin/api/devices').reason).toBe('Requires the operator role');
  });
});
