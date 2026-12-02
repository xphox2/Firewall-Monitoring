import { useQuery } from '@tanstack/react-query';
import { apiFetch, hasMinRole, type MeResponse } from '@/lib/api';

export interface AlertRoles {
  /** Acknowledge, snooze, notes and the bulk actions need the operator role. */
  canOperate: boolean;
  /** Building an event rule from an alert needs the admin role. */
  isAdmin: boolean;
  /** Why an operator control is disabled, or undefined when it is not. */
  operatorTitle: string | undefined;
  /** Why an admin control is disabled, or undefined when it is not. */
  adminTitle: string | undefined;
}

/**
 * The caller's role, as the alert controls need it.
 *
 * The server refuses a viewer's acknowledge or snooze with a 403, and it
 * refuses anybody but an admin the rule suggestion - so those controls are
 * disabled with the reason instead of failing after the click. Until the
 * role is known they stay disabled: they must not flash enabled for a viewer.
 */
export function useAlertRoles(): AlertRoles {
  const { data: me, isLoading } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
  });
  const canOperate = hasMinRole(me?.role, 'operator');
  const isAdmin = hasMinRole(me?.role, 'admin');
  const pending = isLoading ? 'Checking your role…' : undefined;
  return {
    canOperate,
    isAdmin,
    operatorTitle: canOperate ? undefined : (pending ?? 'Requires the operator role'),
    adminTitle: isAdmin ? undefined : (pending ?? 'Requires the admin role'),
  };
}
