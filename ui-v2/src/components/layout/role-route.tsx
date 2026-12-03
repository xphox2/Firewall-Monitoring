import type { ReactNode } from 'react';
import { ShieldAlert } from 'lucide-react';
import type { AdminRole } from '@/lib/api';
import { roleGate, useSession } from '@/lib/role-gate';

/**
 * A page the server serves only to a role (and up).
 *
 * The navigation already hides such a page from a lesser role, but an
 * address typed or bookmarked by hand still opened it, with every control
 * live and every request answered 403. The page now says which role it
 * needs instead of rendering controls that cannot work.
 */
export function RoleRoute({ minRole, children }: { minRole: AdminRole; children: ReactNode }) {
  const { data: me, isPending, isError, refetch } = useSession();
  if (isPending) {
    return (
      <p className="p-6 text-center text-xs text-text-dim" role="status">
        Loading session…
      </p>
    );
  }
  if (isError) {
    return (
      <div
        role="alert"
        className="m-4 flex flex-wrap items-center gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
      >
        <span className="min-w-0 flex-1">Could not load your session, so this page cannot tell your role.</span>
        <button
          type="button"
          onClick={() => void refetch()}
          className="rounded border border-sig-crit/40 bg-bg-panel px-2 py-0.5 font-semibold"
        >
          Retry
        </button>
      </div>
    );
  }
  const gate = roleGate(me?.role, minRole);
  if (gate.allowed) return <>{children}</>;
  return (
    <div
      className="mx-auto mt-10 max-w-md rounded-xl border border-border bg-bg-card p-6 text-center"
      data-testid="role-route-refused"
    >
      <ShieldAlert className="mx-auto h-6 w-6 text-sig-warn-text" aria-hidden="true" />
      <h1 className="mt-2 text-sm font-semibold text-text">{gate.reason}</h1>
      <p className="mt-1 text-xs text-text-dim">
        Your role ({me?.role ?? 'unknown'}) cannot use this page. Ask an administrator if you
        need access.
      </p>
    </div>
  );
}
