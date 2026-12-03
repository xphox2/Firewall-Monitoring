import type { AdminRole } from './api';

/**
 * The role the server requires for an admin API route.
 *
 * A mirror of the two maps `cmd/api/main.go` hands `middleware.RequireRole`
 * (the server's own source of truth). Every other route falls to the method
 * default: GET/HEAD need the viewer role, any mutation the operator role.
 * A Go guardrail test compares these lists with `main.go`, so a route added
 * to (or removed from) either map there fails CI until it is mirrored here.
 *
 * Controls use it through `useRouteGate` (lib/role-gate.ts): the role a
 * button asks for is the role the server will check, not a guess made page
 * by page.
 */

/** Routes every signed-in role may call, any method (the session's own account). */
export const SELF_SERVICE_ROUTES: readonly string[] = [
  '/admin/api/csrf-token',
  '/admin/api/logout',
  '/admin/api/settings/password',
  '/admin/api/me',
  '/admin/api/me/mfa-decline',
  '/admin/api/me/dashboard',
  '/admin/api/2fa/setup',
  '/admin/api/2fa/verify',
  '/admin/api/2fa/disable',
  '/admin/api/passkeys',
  '/admin/api/passkeys/:id',
  '/admin/api/passkeys/register/begin',
  '/admin/api/passkeys/register/finish',
  '/admin/api/passkeys/notices/ack',
];

/** Routes that need the admin role, any method. */
export const ADMIN_ONLY_ROUTES: readonly string[] = [
  '/admin/api/settings',
  '/admin/api/flows/internal-networks',
  '/admin/api/flows/reclassify',
  '/admin/api/settings/test-email',
  '/admin/api/settings/test-webhook',
  '/admin/api/users',
  '/admin/api/users/:id',
  '/admin/api/users/:id/reset-password',
  '/admin/api/users/:id/reset-2fa',
  '/admin/api/users/:id/passkeys',
  '/admin/api/tokens',
  '/admin/api/tokens/:id',
  '/admin/api/probes/:id/regenerate-key',
  '/admin/api/uptime/reset',
  '/admin/api/system',
  '/admin/api/devices/:id/reveal-secret',
  '/admin/api/devices/:id/purge',
  '/admin/api/devices/:id/purge/cancel',
  '/admin/api/devices/:id/purge/estimate',
  '/admin/api/purge-jobs',
  '/admin/api/devices/:id/config-history/diff',
  '/admin/api/devices/:id/config-history/:revId',
  '/admin/api/devices/:id/config-history/:revId/view',
  '/admin/api/ipsec/capabilities',
  '/admin/api/ipsec/preview',
  '/admin/api/ipsec/tunnels',
  '/admin/api/ipsec/tunnels/:id',
  '/admin/api/ipsec/tunnels/:id/preview',
  '/admin/api/ipsec/tunnels/:id/preflight',
  '/admin/api/ipsec/tunnels/:id/deploy',
  '/admin/api/ipsec/tunnels/:id/rollback',
  '/admin/api/ipsec/tunnels/:id/recheck',
  '/admin/api/ipsec/tunnels/:id/deploy/reset',
  '/admin/api/ipsec/tunnels/:id/discover',
  '/admin/api/ipsec/rollback-orphaned',
  '/admin/api/devices/:id/ipsec-hints',
  '/admin/api/irc/servers',
  '/admin/api/irc/servers/:id',
  '/admin/api/irc/servers/test',
  '/admin/api/irc/channels',
  '/admin/api/irc/channels/:id',
  '/admin/api/threat-intel/feeds/:source',
  '/admin/api/threat-intel/global',
  '/admin/api/threat-intel/storm-tuning',
  '/admin/api/event-rules',
  '/admin/api/event-rules/:id',
  '/admin/api/event-rules/test',
  '/admin/api/event-rules/template',
  '/admin/api/event-rule-profiles',
  '/admin/api/event-rule-profiles/:id',
  '/admin/api/event-rule-profiles/:id/clone',
  '/admin/api/event-rule-profiles/:id/toggles',
  '/admin/api/event-rule-profiles/:id/assignments',
  '/admin/api/devices/:id/event-profile',
  '/admin/api/devices/:id/capabilities',
  '/admin/api/capabilities',
  '/admin/api/normalize/backfill',
  '/admin/api/normalize/backfill/status',
  '/admin/api/normalize/backfill/cancel',
  '/admin/api/normalize/backfill/resume',
  '/admin/api/archive/override',
  '/admin/api/archive/chunks/:id/reset',
  '/admin/api/archive/status',
  '/admin/api/archive/settings',
  '/admin/api/archive/settings/test',
  '/admin/api/archive/settings/folders',
  '/admin/api/archive/restores',
  '/admin/api/archive/restores/:id',
  '/admin/api/archive/restores/:id/cancel',
  '/admin/api/archive/restores/:id/resume',
  '/admin/api/sites/:id/event-profile',
  '/admin/api/event-config/effective',
  '/admin/api/alerts/:id/suggested-rule',
];

function segments(path: string): string[] {
  const bare = path.split(/[?#]/, 1)[0] ?? '';
  return bare.replace(/\/+$/, '').split('/').filter(Boolean);
}

/**
 * Whether a concrete path (`/admin/api/users/7`) or a template
 * (`/admin/api/users/:id`) is the route `template` names. A `:param`
 * segment on either side matches any one segment.
 */
export function routeMatches(template: string, path: string): boolean {
  const want = segments(template);
  const got = segments(path);
  if (want.length !== got.length) return false;
  return want.every((seg, i) => seg === got[i] || seg.startsWith(':') || got[i]!.startsWith(':'));
}

/** The least role the server accepts for `method` on `path`. */
export function requiredRoleFor(method: string, path: string): AdminRole {
  if (SELF_SERVICE_ROUTES.some((route) => routeMatches(route, path))) return 'viewer';
  if (ADMIN_ONLY_ROUTES.some((route) => routeMatches(route, path))) return 'admin';
  const verb = method.toUpperCase();
  return verb === 'GET' || verb === 'HEAD' ? 'viewer' : 'operator';
}
