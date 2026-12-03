import { useQuery } from '@tanstack/react-query';
import { apiFetch, hasMinRole, type AdminRole, type MeResponse } from './api';
import { requiredRoleFor } from './route-roles';

/**
 * Role gating for controls.
 *
 * The server refuses a mutation the session's role may not make (viewer =
 * read-only, operator = day-to-day changes, admin = everything). A control
 * that would only earn a 403 is DISABLED, with a title naming the role it
 * needs, instead of being left live as a dead end.
 *
 * ```
 * const gate = useRoleGate('admin');
 * <Button {...gate.props} onClick={save}>Save</Button>
 * ```
 *
 * While the session is still unknown the control is disabled too: the
 * console must not assume a role it has not been told.
 */

export interface RoleGate {
  /** True when the role may use the control. */
  allowed: boolean;
  /** Why the control is disabled, or undefined when it is not. */
  reason: string | undefined;
  /** Spread onto a button/input: `disabled` and `title` only when refused. */
  props: { disabled?: true; title?: string };
}

const ROLE_ARTICLE: Record<AdminRole, string> = {
  viewer: 'the viewer',
  operator: 'the operator',
  admin: 'the admin',
};

/** The sentence shown on a control the role may not use. */
export function roleRequirement(minRole: AdminRole): string {
  return `Requires ${ROLE_ARTICLE[minRole]} role`;
}

export function roleGate(role: AdminRole | undefined, minRole: AdminRole): RoleGate {
  if (hasMinRole(role, minRole)) return { allowed: true, reason: undefined, props: {} };
  const reason = role ? roleRequirement(minRole) : `${roleRequirement(minRole)} (session not loaded)`;
  return { allowed: false, reason, props: { disabled: true, title: reason } };
}

/** The session, shared with the shell (same query key, so no extra request). */
export function useSession() {
  return useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
    staleTime: 60_000,
  });
}

/** The gate for the current session. */
export function useRoleGate(minRole: AdminRole): RoleGate {
  const { data: me } = useSession();
  return roleGate(me?.role, minRole);
}

/**
 * The gate for a control that calls `method path`: the role is the one the
 * server's RequireRole maps name for that route (lib/route-roles.ts), so the
 * control asks for exactly what the server will check.
 *
 * ```
 * const gate = useRouteGate('DELETE', '/admin/api/users/:id');
 * <Button {...gate.props} onClick={remove}>Delete</Button>
 * ```
 */
export function routeGate(role: AdminRole | undefined, method: string, path: string): RoleGate {
  return roleGate(role, requiredRoleFor(method, path));
}

export function useRouteGate(method: string, path: string): RoleGate {
  const { data: me } = useSession();
  return routeGate(me?.role, method, path);
}
