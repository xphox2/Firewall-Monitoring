import { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { useSearchParams } from 'react-router';
import { keepPreviousData, useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Users,
  Key,
  Globe,
  FileText,
  History,
  UserCheck,
  Plus,
  Trash2,
  Copy,
  Check,
  RefreshCw,
  Send,
  Eye,
  FileDown,
  Lock,
} from 'lucide-react';
import {
  apiFetch,
  ApiError,
  hasMinRole,
  setSuppressAuthRedirect,
  SystemSetting,
  withAuthRedirectHold,
} from '@/lib/api';
import { cn, formatDate, formatDateTime, formatRelativeTime } from '@/lib/utils';
import { roleGate, roleRequirement, useSession } from '@/lib/role-gate';
import { leaveGuardMessage, useLeaveGuard } from '@/lib/leave-guard';
import { usePasskeyConfig } from '@/lib/use-passkey-config';
import { loginUrlFor } from '@/lib/login-next';
import { timezoneError, timezoneOptions } from '@/lib/timezones';
import {
  FLOW_RECLASS_EMPTY_LIST_HINT,
  flowReclassNeedsNetworks,
  flowReclassText,
} from '@/lib/flow-view';
import type { FlowReclassStatus } from '@/lib/flows';
import { useTheme } from '@/lib/theme';
import {
  AUDIT_RANGES,
  DEFAULT_AUDIT_FILTERS,
  auditFilterChips,
  parseAuditUrl,
  writeAuditUrl,
} from '@/lib/audit-url';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { MIN_PASSWORD_LENGTH } from '@/components/ui/step-up-auth-dialog';
import { DISPLAY_SETTINGS_QUERY_KEY } from '@/lib/display-timezone';
import {
  describeFlowSource,
  readFlowInternalNetworks,
  type FlowInternalNetworksPayload,
} from '@/lib/flow-internal';
import { StickySaveBar } from '@/components/ui/sticky-save-bar';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { PasskeyCard, TwoFactorCard } from '@/components/profile/security-panels';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { StepUpAuthDialog } from '@/components/ui/step-up-auth-dialog';
import { useToast } from '@/components/ui/toast';
import { ColumnDef } from '@tanstack/react-table';
import { Field } from '@/components/ui/field';
import { Input, Select } from '@/components/ui/input';
import { FilterSelect } from '@/components/ui/filter-bar';
import { Button } from '@/components/ui/button';
import { useFilterLoad } from '@/lib/use-filter-load';
import {
  REPORT_PREVIEW_DEBOUNCE_MS,
  reportExportName,
  reportFrameHeight,
  reportPreviewPath,
  sameReportChoice,
  type ReportChoice,
  type ReportLayout,
  type ReportPeriod,
  type ReportTheme,
} from '@/lib/report-preview';
import { LoadNotice } from '@/components/ui/load-notice';
import { FilterChips, type FilterChip } from '@/components/ui/filter-chips';

type SystemSubTab = 'users' | 'tokens' | 'display' | 'reports' | 'audit' | 'profile';

interface AdminUser {
  id: number;
  username: string;
  role: 'admin' | 'operator' | 'viewer';
  email?: string;
  display_name?: string;
  totp_enabled: boolean;
  disabled?: boolean;
  must_change_password?: boolean;
  last_login_at?: string;
  created_at?: string;
}

interface APITokenRow {
  id: number;
  name: string;
  prefix: string;
  scope: 'read' | 'write' | 'admin';
  expires_at?: string | null;
  last_used_at?: string | null;
  revoked_at?: string | null;
  created_at: string;
}

interface AuditLogEntry {
  id: number;
  // models.AuditLog wire names. `timestamp`/`status_code`/`path` do not exist,
  // so every row showed a blank time and a red "undefined" status.
  created_at: string;
  actor: string;
  actor_id: number;
  method: string;
  action: string;
  target: string;
  status: number;
  ip_address: string;
  user_agent: string;
}

/**
 * The lowest role each tab is useful to.
 *
 * It mirrors the server's role maps: users, tokens, the settings list and
 * the flow-classification endpoints are admin-only, so a non-admin opening
 * those tabs only ever saw errors. Reports (preview, send), the audit log
 * and the profile are open to the other roles.
 */
const TAB_MIN_ROLE: Record<SystemSubTab, 'viewer' | 'admin'> = {
  users: 'admin',
  tokens: 'admin',
  display: 'admin',
  reports: 'viewer',
  audit: 'viewer',
  profile: 'viewer',
};

const SYSTEM_TABS: { id: SystemSubTab; label: string; icon: typeof Users }[] = [
  { id: 'users', label: 'Users & RBAC', icon: Users },
  { id: 'tokens', label: 'API Tokens', icon: Key },
  { id: 'display', label: 'Display & Flows', icon: Globe },
  { id: 'reports', label: 'Email Reports', icon: FileText },
  { id: 'audit', label: 'Audit Log', icon: History },
  { id: 'profile', label: 'My Profile & 2FA', icon: UserCheck },
];

export function SystemWorkspace() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { data: me, isPending: mePending } = useSession();
  const role = me?.role;
  const tabs = SYSTEM_TABS.filter((t) => hasMinRole(role, TAB_MIN_ROLE[t.id]));
  const requested = searchParams.get('tab') as SystemSubTab | null;
  const requestedKnown = SYSTEM_TABS.some((t) => t.id === requested);
  /*
   * The tab on screen.
   *
   * A tab the role may not use falls back to the first one it may (a viewer
   * deep-linking to Users lands on the reports, not on an error page). With
   * no tab in the URL an admin opens on Users, everyone else on their
   * profile.
   */
  const fallback: SystemSubTab = hasMinRole(role, 'admin') ? 'users' : 'profile';
  const activeTab: SystemSubTab =
    requested && requestedKnown && hasMinRole(role, TAB_MIN_ROLE[requested]) ? requested : fallback;
  // The session is not known yet and the URL asks for an admin tab: wait,
  // rather than flashing the profile and then jumping.
  const waitingForSession =
    !me && mePending && !!requested && requestedKnown && TAB_MIN_ROLE[requested] === 'admin';

  const { toast: guardToast } = useToast();
  const setTab = (tab: SystemSubTab) => {
    // Switching the tab unmounts the panel on screen. If it is showing a
    // value the server will not show again (a new API token, recovery
    // codes), the switch is refused exactly as a shell link would be.
    const guarded = tab !== activeTab ? leaveGuardMessage() : null;
    if (guarded) {
      guardToast({ title: 'Not yet', description: guarded, variant: 'warning' });
      return;
    }
    setSearchParams({ tab }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-accent-text">
            <Users className="h-3.5 w-3.5" />
            Configuration / System & Access
          </div>
          <h1 className="text-xl font-semibold text-text mt-0.5">
            System, Users, RBAC & Audit Trail
          </h1>
          <p className="text-xs text-text-dim mt-0.5">
            Role-based access control, scoped API tokens, timezone & internal network classification, scheduled reports, and security audit trail.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1 rounded-lg bg-bg-panel p-1 border border-border self-start">
          {tabs.map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                aria-pressed={activeTab === t.id}
                onClick={() => setTab(t.id)}
                className={cn(
                  'flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
                  activeTab === t.id
                    ? 'bg-bg-card text-text shadow-xs border border-border'
                    : 'text-text-dim hover:text-text'
                )}
              >
                <Icon className="h-3.5 w-3.5 text-accent" />
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {me && requested && requestedKnown && requested !== activeTab && (
        <p role="status" className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
          That section {roleRequirement(TAB_MIN_ROLE[requested]).toLowerCase()}. Showing what your
          role can open instead.
        </p>
      )}

      {waitingForSession ? (
        <div role="status" className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
          Loading your session…
        </div>
      ) : (
        <>
          {activeTab === 'users' && <UsersRbacSubTab />}
          {activeTab === 'tokens' && <ApiTokensSubTab />}
          {activeTab === 'display' && <DisplayAndFlowsSubTab />}
          {activeTab === 'reports' && <EmailReportsSubTab />}
          {activeTab === 'audit' && <AuditLogSubTab />}
          {activeTab === 'profile' && <MyProfileSubTab />}
        </>
      )}
    </div>
  );
}

// ============================================================================
// SUB-TAB 1: USERS & RBAC
// ============================================================================
function UsersRbacSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const {
    data: usersList,
    isLoading,
    isError: usersError,
    error: usersFailure,
    refetch: refetchUsers,
  } = useQuery({
    queryKey: ['admin-users'],
    queryFn: () => apiFetch<AdminUser[] | null>('/admin/api/users'),
  });

  const users = usersList ?? [];
  const { data: me } = useSession();
  // "Remove passkeys" is only offered when passkeys exist on this server.
  const { availability: passkeys } = usePasskeyConfig();
  const [userToResetPassword, setUserToResetPassword] = useState<AdminUser | null>(null);
  const [userToReset2fa, setUserToReset2fa] = useState<AdminUser | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newRole, setNewRole] = useState<'admin' | 'operator' | 'viewer'>('operator');
  // The backend generates the temporary password and returns it exactly once;
  // there is no reset-password UI, so losing it here meant creating an account
  // nobody could ever sign in to.
  const [createdCred, setCreatedCred] = useState<{
    username: string;
    password: string;
    note: string;
    title: string;
  } | null>(null);
  // Until it is dismissed, a reload, a shell link or the Back button would
  // lose the temporary password just as surely as closing the drawer.
  useLeaveGuard(
    createdCred !== null && createdCred.password !== '',
    'The temporary password is shown only once. Copy it, then press "I have copied it" before leaving.',
  );
  const [userToDelete, setUserToDelete] = useState<AdminUser | null>(null);
  const [userToClearPasskeys, setUserToClearPasskeys] = useState<AdminUser | null>(null);

  const createUserMutation = useMutation({
    mutationFn: async () =>
      apiFetch<{ user?: { username?: string }; temp_password?: string }>('/admin/api/users', {
        method: 'POST',
        body: {
          username: newUsername.trim(),
          role: newRole,
        },
      }),
    onSuccess: (data) => {
      setCreatedCred({
        username: data?.user?.username ?? newUsername.trim(),
        password: data?.temp_password ?? '',
        note: 'Copy the temporary password now — it is not stored in plaintext and cannot be shown again.',
        title: 'Account created',
      });
      toast({ title: 'User created', variant: 'success' });
      setDrawerOpen(false);
      setNewUsername('');
      setNewRole('operator');
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to create user', description: err.message, variant: 'error' });
    },
  });

  const updateRoleMutation = useMutation({
    mutationFn: async ({ id, role }: { id: number; role: string }) =>
      apiFetch(`/admin/api/users/${id}`, { method: 'PUT', body: { role } }),
    onSuccess: () => {
      toast({ title: 'User role updated', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Role update failed', description: err.message, variant: 'error' });
    },
  });

  const reset2faMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/users/${id}/reset-2fa`, { method: 'POST' }),
    onSuccess: () => {
      toast({ title: 'User 2FA reset', variant: 'info' });
      setUserToReset2fa(null);
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Could not reset 2FA', description: err.message, variant: 'error' });
    },
  });

  const deleteUserMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/users/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'User deleted', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Delete failed', description: err.message, variant: 'error' });
    },
  });

  const resetPasswordMutation = useMutation({
    mutationFn: async (userId: number) =>
      apiFetch<{ temp_password?: string }>(`/admin/api/users/${userId}/reset-password`, {
        method: 'POST',
      }),
    onSuccess: (data, userId) => {
      const user = users.find((u) => u.id === userId);
      setCreatedCred({
        username: user?.username ?? `user ${userId}`,
        password: data?.temp_password ?? '',
        note: 'Password reset. Every session was revoked and all passkeys removed. Copy the temporary password now.',
        title: 'Password reset',
      });
      setUserToResetPassword(null);
      toast({ title: 'Password reset', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Password reset failed', description: err.message, variant: 'error' }),
  });

  const toggleDisabledMutation = useMutation({
    mutationFn: async ({ id, disabled }: { id: number; disabled: boolean }) =>
      apiFetch(`/admin/api/users/${id}`, { method: 'PUT', body: { disabled } }),
    onSuccess: (_data, vars) => {
      toast({ title: vars.disabled ? 'User disabled' : 'User enabled', variant: 'info' });
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Update failed', description: err.message, variant: 'error' }),
  });

  const removePasskeysMutation = useMutation({
    mutationFn: async (id: number) => {
      const call = () => apiFetch(`/admin/api/users/${id}/passkeys`, { method: 'DELETE' });
      // Your OWN passkeys: the server bumps your token version and re-issues
      // this session in the response, the same as removing one on the
      // Profile page. The 401 redirect is held for the call so a background
      // poll caught between the two does not sign you out. Your own row
      // hides the button once the session is known, but before it loads
      // every row offers it, so an unknown session is held too (a hold
      // around another user's removal changes nothing: this session stays
      // valid throughout).
      return !me || id === me.id ? withAuthRedirectHold(call) : call();
    },
    onSuccess: (_data, id) => {
      toast({
        title: 'Passkeys removed',
        description: id === me?.id ? 'Your other sessions were signed out.' : undefined,
        variant: 'info',
      });
      setUserToClearPasskeys(null);
      queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: Error) =>
      toast({ title: 'Could not remove passkeys', description: err.message, variant: 'error' }),
  });

  const columns = useMemo<ColumnDef<AdminUser, unknown>[]>(
    () => [
      {
        accessorKey: 'username',
        header: 'User',
        cell: ({ row }) => (
          <div>
            <div className="font-semibold text-text">
              {/* Its own element: the name stays an exact, selectable value next to the marker. */}
              <span>{row.original.username}</span>
              {row.original.id === me?.id && (
                <span className="ml-1.5 rounded bg-accent/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-accent-text">
                  you
                </span>
              )}
            </div>
            {row.original.email && (
              <div className="text-[11px] text-text-dim">{row.original.email}</div>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'role',
        header: 'RBAC Role',
        cell: ({ row }) => (
          <select
            value={row.original.role}
            disabled={row.original.id === me?.id}
            title={row.original.id === me?.id ? 'You cannot change your own role' : undefined}
            onChange={(e) => updateRoleMutation.mutate({ id: row.original.id, role: e.target.value })}
            aria-label={`Role for ${row.original.username}`}
            className="rounded border border-border bg-bg-panel px-2 py-1 text-xs font-medium text-text disabled:opacity-50"
          >
            <option value="viewer">Viewer (Read-Only)</option>
            <option value="operator">Operator (Day-to-Day Ops)</option>
            <option value="admin">Admin (Full Control)</option>
          </select>
        ),
      },
      {
        id: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {row.original.disabled && (
              <span className="rounded bg-sig-crit/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-sig-crit-text">
                Disabled
              </span>
            )}
            {row.original.must_change_password && (
              <span className="rounded bg-sig-warn/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-sig-warn-text">
                Password change
              </span>
            )}
            {!row.original.disabled && !row.original.must_change_password && (
              <span className="rounded bg-sig-ok/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-sig-ok-text">
                Active
              </span>
            )}
          </div>
        ),
      },
      {
        accessorKey: 'totp_enabled',
        header: 'MFA Status',
        cell: ({ row }) => (
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                row.original.totp_enabled
                  ? 'bg-sig-ok/15 text-sig-ok-text'
                  : 'bg-bg-panel text-text-dim'
              )}
            >
              {row.original.totp_enabled ? 'TOTP Active' : 'No TOTP'}
            </span>
          </div>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => {
          /*
           * Your own row has no account actions. Resetting your own
           * password or 2FA from here, or deleting yourself, ends the very
           * session doing it; the profile tab is where your own credentials
           * are changed.
           */
          if (row.original.id === me?.id) {
            return (
              <div className="flex flex-wrap items-center justify-end gap-1.5">
                <span className="text-[11px] text-text-faint">
                  Your own account — use My Profile
                </span>
                <button
                  type="button"
                  disabled
                  title="You cannot disable your own account"
                  className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim disabled:opacity-40"
                >
                  Disable
                </button>
              </div>
            );
          }
          return (
            <div className="flex flex-wrap items-center justify-end gap-1.5">
              <button
                type="button"
                onClick={() =>
                  toggleDisabledMutation.mutate({
                    id: row.original.id,
                    disabled: !row.original.disabled,
                  })
                }
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:opacity-40"
              >
                {row.original.disabled ? 'Enable' : 'Disable'}
              </button>
              <button
                type="button"
                onClick={() => setUserToResetPassword(row.original)}
                className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text disabled:opacity-40"
              >
                Reset password
              </button>
              {row.original.totp_enabled && (
                <button
                  type="button"
                  onClick={() => setUserToReset2fa(row.original)}
                  className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text"
                >
                  Reset 2FA
                </button>
              )}
              {passkeys !== 'disabled' && (
                <button
                  type="button"
                  onClick={() => setUserToClearPasskeys(row.original)}
                  className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] text-text-dim hover:text-text"
                  title="Remove every passkey for this user"
                >
                  Remove passkeys
                </button>
              )}
              <button
                type="button"
                onClick={() => setUserToDelete(row.original)}
                className="rounded border border-sig-crit/30 bg-sig-crit/10 p-1 text-sig-crit-text hover:bg-sig-crit/20"
                aria-label={`Delete user ${row.original.username}`}
                title="Delete user"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        },
      },
    ],
    [updateRoleMutation, toggleDisabledMutation, me?.id, passkeys]
  );

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-text">Admin Console Users ({users.length})</h2>
          <p className="text-xs text-text-dim">
            Manage RBAC roles (`viewer`, `operator`, `admin`), MFA status, and account lifecycle.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setDrawerOpen(true)}
          className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90"
        >
          <Plus className="h-3.5 w-3.5" />
          Create User
        </button>
      </div>

      <ResponsiveDataView
        data={users}
        columns={columns}
        isLoading={isLoading}
        isError={usersError}
        error={usersFailure}
        onRetry={() => void refetchUsers()}
        emptyTitle="No users found."
        renderMobileCard={(u) => (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-text">
                <span>{u.username}</span>
                {u.id === me?.id ? <span className="font-normal text-text-dim"> (you)</span> : null}
              </span>
              <span className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
                {u.role}
              </span>
            </div>
            <div className="text-xs text-text-dim">{u.email || 'No email'}</div>
          </div>
        )}
      />

      <SlideOverDrawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        title="Create Admin User"
        subtitle="New accounts are flagged to rotate their temporary password on first login."
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button  variant="secondary"
              type="button"
              onClick={() => setDrawerOpen(false)}
              
            >
              Cancel
            </Button>
            <Button  className="px-4"
              type="button"
              disabled={newUsername.trim().length < 3 || createUserMutation.isPending}
              onClick={() => createUserMutation.mutate()}
              
            >
              {createUserMutation.isPending ? 'Creating…' : 'Create User'}
            </Button>
          </div>
        }
      >
        <div className="space-y-4">
          <div>
            <Field
              label="Username"
              hint="At least 3 characters. Usernames are permanent — they identify the account in the audit log."
            >
              <Input
                type="text"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="jdoe"
               
              />
            </Field>
          </div>
          <div>
            <Field label="RBAC Role">
              <Select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as 'admin' | 'operator' | 'viewer')}
               
              >
                <option value="viewer">Viewer (Read-Only)</option>
                <option value="operator">Operator (Day-to-Day Ops)</option>
                <option value="admin">Admin (Full Control)</option>
              </Select>
            </Field>
          </div>
          <p className="text-[11px] leading-relaxed text-text-dim">
            The server generates a temporary password and shows it once after the account is
            created. The account is forced to rotate it at first login.
          </p>
        </div>
      </SlideOverDrawer>

      <SlideOverDrawer
        open={!!createdCred}
        onOpenChange={(open) => {
          if (!open) setCreatedCred(null);
        }}
        title={createdCred?.title ?? 'Credential'}
        subtitle={createdCred?.note ?? ''}
        footer={
          <Button  className="px-4"
            type="button"
            onClick={() => setCreatedCred(null)}
            
          >
            I have copied it
          </Button>
        }
      >
        {createdCred && (
          <div className="space-y-3">
            <div>
              <span className="block text-xs font-medium text-text-dim">Username</span>
              <span className="font-mono text-sm text-text">{createdCred.username}</span>
            </div>
            <div>
              <span className="block text-xs font-medium text-text-dim">Temporary password</span>
              <div className="mt-1 flex items-center gap-2">
                <code className="flex-1 break-all rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text">
                  {createdCred.password || '(server returned no password)'}
                </code>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard
                      ?.writeText(createdCred.password)
                      .then(() => toast({ title: 'Password copied', variant: 'success' }))
                      .catch(() =>
                        toast({
                          title: 'Copy failed',
                          description: 'Select the password and copy it manually.',
                          variant: 'error',
                        }),
                      );
                  }}
                  className="rounded-md border border-border px-2.5 py-2 text-xs text-text-dim hover:text-text"
                >
                  Copy
                </button>
              </div>
            </div>
          </div>
        )}
      </SlideOverDrawer>

      <ConfirmDialog
        open={!!userToResetPassword}
        onOpenChange={(open) => {
          if (!open) setUserToResetPassword(null);
        }}
        title={`Reset the password of ${userToResetPassword?.username ?? ''}?`}
        description="A new temporary password is generated and shown once. Every session of this user is signed out, all their passkeys are removed, and they must change the password at the next sign-in."
        confirmLabel="Reset password"
        destructive
        pending={resetPasswordMutation.isPending}
        onConfirm={() => userToResetPassword && resetPasswordMutation.mutate(userToResetPassword.id)}
      />

      <ConfirmDialog
        open={!!userToReset2fa}
        onOpenChange={(open) => {
          if (!open) setUserToReset2fa(null);
        }}
        title={`Reset two-factor authentication for ${userToReset2fa?.username ?? ''}?`}
        description="Their authenticator and recovery codes stop working and the account signs in with the password alone until they enrol again."
        confirmLabel="Reset 2FA"
        destructive
        pending={reset2faMutation.isPending}
        onConfirm={() => userToReset2fa && reset2faMutation.mutate(userToReset2fa.id)}
      />

      <ConfirmDialog
        open={!!userToClearPasskeys}
        onOpenChange={(open) => {
          if (!open) setUserToClearPasskeys(null);
        }}
        title={`Remove every passkey for ${userToClearPasskeys?.username ?? ''}?`}
        description={
          userToClearPasskeys && userToClearPasskeys.id === me?.id
            ? 'Your registered passkeys stop working and your other sessions are signed out; this session stays signed in. Your password keeps working.'
            : 'Their registered passkeys stop working and their sessions are revoked. They can register new ones after signing in.'
        }
        confirmLabel="Remove passkeys"
        destructive
        pending={removePasskeysMutation.isPending}
        onConfirm={() =>
          userToClearPasskeys && removePasskeysMutation.mutate(userToClearPasskeys.id)
        }
      />

      <ConfirmDialog
        open={!!userToDelete}
        onOpenChange={(open) => {
          if (!open) setUserToDelete(null);
        }}
        title={`Delete user ${userToDelete?.username ?? ''}?`}
        description="The account and its API tokens stop working immediately. This cannot be undone."
        confirmLabel="Delete user"
        destructive
        pending={deleteUserMutation.isPending}
        onConfirm={() => {
          if (!userToDelete) return;
          deleteUserMutation.mutate(userToDelete.id, {
            onSuccess: () => setUserToDelete(null),
          });
        }}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 2: API TOKENS
// ============================================================================
function ApiTokensSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const {
    data: tokensList,
    isLoading,
    isError: tokensError,
    error: tokensFailure,
    refetch: refetchTokens,
  } = useQuery({
    queryKey: ['api-tokens'],
    queryFn: () => apiFetch<APITokenRow[] | null>('/admin/api/tokens'),
  });
  const [tokenToRevoke, setTokenToRevoke] = useState<APITokenRow | null>(null);

  const tokens = tokensList ?? [];

  const [tokenName, setTokenName] = useState('');
  const [tokenScope, setTokenScope] = useState<'read' | 'write' | 'admin'>('read');
  const [tokenExpiryDays, setTokenExpiryDays] = useState('0');
  const [mintedSecret, setMintedSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // The token is shown exactly once. Until it is dismissed, a reload or a
  // jump through the command palette would lose it.
  useLeaveGuard(
    mintedSecret !== null,
    'The new API token is shown only once. Copy it, then press "Done" before leaving.',
  );

  const createTokenMutation = useMutation({
    mutationFn: async () =>
      apiFetch<{ token: string; token_meta?: APITokenRow }>('/admin/api/tokens', {
        method: 'POST',
        body: {
          name: tokenName.trim(),
          scope: tokenScope,
          // 0 = never expires; the server accepts 0..3650.
          expires_in_days: Math.max(0, Math.floor(Number(tokenExpiryDays) || 0)),
        },
      }),
    onSuccess: (res) => {
      if (res?.token) {
        setMintedSecret(res.token);
      }
      setTokenName('');
      toast({ title: 'API token minted', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Failed to create token', description: err.message, variant: 'error' });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: async (id: number) => apiFetch(`/admin/api/tokens/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      toast({ title: 'API token revoked', variant: 'info' });
      setTokenToRevoke(null);
      queryClient.invalidateQueries({ queryKey: ['api-tokens'] });
    },
    onError: (err: Error) => {
      // This one matters most: a silently-failed revoke leaves the operator
      // believing the token is dead when it is still live.
      toast({ title: 'Could not revoke the token', description: err.message, variant: 'error' });
    },
  });

  const columns = useMemo<ColumnDef<APITokenRow, unknown>[]>(
    () => [
      {
        accessorKey: 'name',
        header: 'Token Name',
        cell: ({ row }) => <span className="font-semibold text-text">{row.original.name}</span>,
      },
      {
        accessorKey: 'prefix',
        header: 'Prefix',
        cell: ({ row }) => (
          <code className="rounded bg-bg-panel px-2 py-0.5 text-xs font-mono text-text-dim">
            {row.original.prefix}…
          </code>
        ),
      },
      {
        accessorKey: 'scope',
        header: 'Scope',
        cell: ({ row }) => (
          <span className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
            {row.original.scope}
          </span>
        ),
      },
      {
        accessorKey: 'last_used_at',
        header: 'Last Used',
        cell: ({ row }) => (
          <span className="text-xs text-text-dim">
            {row.original.last_used_at ? formatRelativeTime(row.original.last_used_at) : 'Never'}
          </span>
        ),
      },
      {
        id: 'status',
        header: 'Status',
        cell: ({ row }) => {
          const revoked = Boolean(row.original.revoked_at);
          const expired = Boolean(
            row.original.expires_at &&
              new Date(row.original.expires_at).getTime() < Date.now(),
          );
          const label = revoked ? 'revoked' : expired ? 'expired' : 'active';
          return (
            <div className="space-y-0.5">
              <span
                className={cn(
                  'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                  label === 'active'
                    ? 'bg-sig-ok/15 text-sig-ok-text'
                    : label === 'expired'
                      ? 'bg-sig-warn/15 text-sig-warn-text'
                      : 'bg-bg-panel text-text-faint',
                )}
              >
                {label}
              </span>
              {row.original.expires_at && (
                <div className="font-mono text-[10px] text-text-faint">
                  {(() => {
                    const diff =
                      new Date(row.original.expires_at as string).getTime() - Date.now();
                    if (!Number.isFinite(diff)) return 'expiry unknown';
                    if (Math.abs(diff) < 86_400_000) return diff < 0 ? 'expired today' : 'today';
                    const days = Math.round(Math.abs(diff) / 86_400_000);
                    return diff < 0 ? `${days}d ago` : `in ${days}d`;
                  })()}
                </div>
              )}
            </div>
          );
        },
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex justify-end">
            {!row.original.revoked_at && (
              <button
                type="button"
                onClick={() => setTokenToRevoke(row.original)}
                className="flex items-center gap-1 rounded border border-sig-crit/30 bg-sig-crit/10 px-2.5 py-1 text-xs font-medium text-sig-crit-text hover:bg-sig-crit/20"
              >
                <Trash2 className="h-3 w-3" />
                Revoke
              </button>
            )}
          </div>
        ),
      },
    ],
    []
  );

  return (
    <div className="space-y-5">
      {/* Mint Token Bar */}
      <div className="rounded-xl border border-border bg-bg-card p-4 space-y-3">
        <h2 className="text-sm font-semibold text-text">Mint New Scoped API Token</h2>
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <input
            type="text"
            value={tokenName}
            onChange={(e) => setTokenName(e.target.value)}
            aria-label="Token name (at least 3 characters)"
            minLength={3}
            placeholder="Token description (e.g. Grafana Reader)"
            className="sm:col-span-2 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text"
          />
          <input
            type="number"
            min={0}
            max={3650}
            step={1}
            value={tokenExpiryDays}
            onChange={(e) => setTokenExpiryDays(e.target.value)}
            aria-label="Token lifetime in days (0 = never expires)"
            placeholder="Days (0 = never)"
            className="rounded-md border border-border bg-bg-panel px-3 py-1.5 font-mono text-xs text-text"
          />
          <Select  className="rounded-md px-3 py-1.5"
            aria-label="Token scope"
            value={tokenScope}
            onChange={(e) => setTokenScope(e.target.value as 'read' | 'write' | 'admin')}
            
          >
            <option value="read">Scope: Read-Only (Viewer)</option>
            <option value="write">Scope: Read/Write (Operator)</option>
            <option value="admin">Scope: Admin</option>
          </Select>
          <button
            type="button"
            disabled={tokenName.trim().length < 3 || createTokenMutation.isPending}
            title={tokenName.trim().length < 3 ? 'Give the token a name of at least 3 characters' : undefined}
            onClick={() => createTokenMutation.mutate()}
            className="flex items-center justify-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
          >
            <Key className="h-3.5 w-3.5" />
            Generate Token
          </button>
        </div>

        {mintedSecret && (
          <div className="mt-3 rounded-lg border border-sig-ok/40 bg-sig-ok/10 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-sig-ok-text">
                Copy your new API token now — it will never be shown again:
              </div>
              <code className="block mt-1 font-mono text-xs text-text break-all">
                {mintedSecret}
              </code>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const done = navigator.clipboard
                    ? navigator.clipboard.writeText(mintedSecret)
                    : Promise.reject(new Error('clipboard unavailable'));
                  void done
                    .then(() => {
                      setCopied(true);
                      setTimeout(() => setCopied(false), 2000);
                    })
                    .catch(() =>
                      toast({
                        title: 'Copy failed',
                        description: 'Select the token and copy it manually.',
                        variant: 'error',
                      }),
                    );
                }}
                className="flex items-center gap-1.5 rounded-md bg-bg-card px-3 py-1.5 text-xs font-semibold text-text border border-border"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-sig-ok-text" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied' : 'Copy Token'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMintedSecret(null);
                  setCopied(false);
                }}
                className="rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-dim hover:text-text"
              >
                Done
              </button>
            </div>
          </div>
        )}
      </div>

      <ResponsiveDataView
        data={tokens}
        columns={columns}
        isLoading={isLoading}
        isError={tokensError}
        error={tokensFailure}
        onRetry={() => void refetchTokens()}
        emptyTitle="No active API tokens."
        renderMobileCard={(t) => (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-text">{t.name}</span>
              <span className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
                {t.scope}
              </span>
            </div>
            <div className="text-xs font-mono text-text-dim">{t.prefix}…</div>
            {!t.revoked_at && (
              <button
                type="button"
                onClick={(event) => {
                  event.stopPropagation();
                  setTokenToRevoke(t);
                }}
                className="rounded border border-sig-crit/30 bg-sig-crit/10 px-2.5 py-1 text-xs font-medium text-sig-crit-text"
              >
                Revoke
              </button>
            )}
          </div>
        )}
      />

      <ConfirmDialog
        open={!!tokenToRevoke}
        onOpenChange={(open) => {
          if (!open) setTokenToRevoke(null);
        }}
        title={`Revoke the API token "${tokenToRevoke?.name ?? ''}"?`}
        description="Anything using this token stops working at once. A revoked token cannot be restored; a new one has to be minted and deployed."
        confirmLabel="Revoke token"
        destructive
        pending={revokeMutation.isPending}
        onConfirm={() => tokenToRevoke && revokeMutation.mutate(tokenToRevoke.id)}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 3: DISPLAY, TIMEZONE, FLOW CLASSIFICATION & NORMALIZE BACKFILL
// ============================================================================
const DISPLAY_KEYS = [
  'display_timezone',
  'public_refresh_interval',
  'public_show_vpn',
  'public_show_connections',
  'dashboard_health_refresh_seconds',
  'flow_internal_auto',
  'flow_internal_networks',
] as const;

function DisplayAndFlowsSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: settingsList, isLoading } = useQuery({
    queryKey: ['settings'],
    queryFn: () => apiFetch<SystemSetting[]>('/admin/api/settings'),
  });

  /*
   * The backfill status.
   *
   * The field names are the SERVER's: `models.NormalizeBackfillJob` has
   * `status`, `rows_scanned`, `rows_written` and `error` — there is no
   * `state`, no `processed`, no `total` and no `last_error`. The console
   * read `state`, so the status line always read "idle" no matter what the
   * job was doing.
   *
   * `history`, `resumable` and `hint` are SIBLINGS of `data` in the
   * response envelope, so they only arrive because the API client keeps
   * them (see `unwrapEnvelope` in lib/api.ts).
   */
  const {
    data: backfillStatus,
    error: backfillFailure,
    refetch: refetchBackfill,
  } = useQuery({
    queryKey: ['normalize-backfill'],
    queryFn: () =>
      apiFetch<{
        id?: number;
        status?: string;
        rows_scanned?: number;
        rows_written?: number;
        error?: string;
        resumable?: boolean;
        hint?: string;
        history?: Array<{ id?: number; status?: string; finished_at?: string | null }> | null;
      }>('/admin/api/normalize/backfill/status'),
    refetchInterval: 10_000,
  });
  // The status answers 404 until a job was ever queued: that is "idle", not
  // a failure. Any other failure must not read as idle.
  const backfillNeverRun = backfillFailure instanceof ApiError && backfillFailure.status === 404;
  const backfillUnavailable = !!backfillFailure && !backfillNeverRun;
  // The worker's active states (`GetActiveNormalizeBackfillJob`): Cancel
  // applies to these, and a new start would only be refused while one runs.
  const backfillActive = ['pending', 'running', 'paused', 'cancelling'].includes(
    backfillStatus?.status ?? '',
  );
  // `cancelling` is already on its way out; asking again would be a 409.
  const backfillCancellable = backfillActive && backfillStatus?.status !== 'cancelling';
  const { data: sessionMe } = useSession();

  /*
   * The networks that count as INTERNAL right now.
   *
   * `GET /admin/api/flows/internal-networks` answers with the manual list
   * PLUS everything derived from the monitored devices - their interface
   * addresses, their subnets and their management address. The operator
   * needs to see that list, with each entry's source: a provider segment
   * derived from a device's WAN mask silently turns every outbound flow
   * into an internal one, and this is the only place that shows it.
   */
  const {
    data: internalNetworks,
    isLoading: internalNetworksLoading,
    isError: internalNetworksError,
    refetch: refetchInternalNetworks,
  } = useQuery({
    queryKey: ['flow-internal-networks'],
    queryFn: () => apiFetch<FlowInternalNetworksPayload>('/admin/api/flows/internal-networks'),
  });
  const effectiveNetworks = useMemo(
    () => readFlowInternalNetworks(internalNetworks),
    [internalNetworks],
  );

  const serverMap = useMemo(() => {
    const m: Record<string, string> = {
      display_timezone: 'America/New_York',
      public_refresh_interval: '30',
      public_show_vpn: 'false',
      public_show_connections: 'false',
      dashboard_health_refresh_seconds: '60',
      flow_internal_auto: 'true',
      flow_internal_networks: '',
    };
    for (const s of settingsList ?? []) {
      if ((DISPLAY_KEYS as readonly string[]).includes(s.key)) {
        m[s.key] = s.value ?? '';
      }
    }
    return m;
  }, [settingsList]);

  const [draft, setDraft] = useState<Record<string, string>>({});
  const [backfillAuthOpen, setBackfillAuthOpen] = useState(false);
  const [backfillResumeOpen, setBackfillResumeOpen] = useState(false);
  const [backfillCancelOpen, setBackfillCancelOpen] = useState(false);
  const [reclassifyConfirmOpen, setReclassifyConfirmOpen] = useState(false);

  const cancelBackfillMutation = useMutation({
    mutationFn: async () =>
      apiFetch<{ status?: string }>('/admin/api/normalize/backfill/cancel', { method: 'POST' }),
    onSuccess: (job) => {
      setBackfillCancelOpen(false);
      toast({
        title: job?.status === 'cancelling' ? 'Backfill stopping' : 'Backfill cancelled',
        description:
          job?.status === 'cancelling'
            ? 'The worker stops after the current batch. The job can be resumed later.'
            : 'The job can be resumed later.',
        variant: 'info',
      });
      queryClient.invalidateQueries({ queryKey: ['normalize-backfill'] });
    },
    onError: (err: Error) => {
      setBackfillCancelOpen(false);
      toast({ title: 'Could not cancel the backfill', description: err.message, variant: 'error' });
      queryClient.invalidateQueries({ queryKey: ['normalize-backfill'] });
    },
  });

  /*
   * Where the history rewrite stands. The status sits next to the setting
   * it belongs to: without it the operator pressed "Reclassify" and had to
   * open the Flows page to learn whether anything happened.
   */
  const { data: reclassStatus } = useQuery({
    queryKey: ['flow-reclass-status'],
    queryFn: () => apiFetch<FlowReclassStatus | null>('/admin/api/flows/reclassify/status'),
    refetchInterval: 30_000,
  });
  const reclassRunning = flowReclassText(reclassStatus);
  const reclassText =
    reclassRunning ||
    (reclassStatus?.phase === 'done'
      ? reclassStatus.vacuum_hint
        ? 'Flow history is classified with the current networks. The rewrite left dead rows behind. To reclaim the space, run VACUUM (PARALLEL 0, ANALYZE) flow_rollups with maintenance_work_mem set to 1GB for that session. docs/OPERATIONS.md has the exact command.'
        : 'Flow history is classified with the current networks.'
      : '');

  useEffect(() => {
    setDraft(serverMap);
    // The console-wide display timezone is hydrated by the SHELL, from
    // `/admin/api/display-settings` (every role may read it). This tab must
    // NOT set it: the list above comes from the ADMIN-only settings
    // endpoint, so for a non-admin - or after a failed request - it holds the
    // DEFAULT and would overwrite the real zone with it.
  }, [serverMap]);

  const dirtyKeys = useMemo(() => {
    return DISPLAY_KEYS.filter((k) => (draft[k] ?? '') !== (serverMap[k] ?? ''));
  }, [draft, serverMap]);

  /*
   * The timezone is checked BEFORE it is saved. The server stores whatever
   * it is sent, and the value is then pushed into every console's timestamp
   * formatting - a typo would be saved and every timestamp would silently
   * fall back to another zone.
   */
  const timezoneDraft = draft.display_timezone ?? '';
  const timezoneInvalid = dirtyKeys.includes('display_timezone') ? timezoneError(timezoneDraft) : null;
  const timezoneChoices = useMemo(() => timezoneOptions(timezoneDraft), [timezoneDraft]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (timezoneInvalid) throw new Error(timezoneInvalid);
      const payload: SystemSetting[] = dirtyKeys.map((key) => ({
        key,
        value: (draft[key] ?? '').trim(),
        category: 'display',
      }));
      return apiFetch('/admin/api/settings', { method: 'POST', body: payload });
    },
    onSuccess: () => {
      toast({ title: 'Display & classification settings saved', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      // The shell hydrates the console-wide display timezone from
      // `/admin/api/display-settings`; invalidate it so the new zone is
      // picked up (and applied) without a reload. The shell is the only
      // writer of the timezone: this tab's own settings list is the
      // ADMIN-only endpoint, so it is not a source every role can read.
      queryClient.invalidateQueries({ queryKey: DISPLAY_SETTINGS_QUERY_KEY });
      // The "networks in effect now" list is derived from the setting that
      // was just saved, so it has to be re-read.
      queryClient.invalidateQueries({ queryKey: ['flow-internal-networks'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Save failed', description: err.message, variant: 'error' });
    },
  });

  const reclassifyMutation = useMutation({
    mutationFn: async () => apiFetch('/admin/api/flows/reclassify', { method: 'POST' }),
    onSuccess: () => {
      toast({
        title: 'Reclassification queued',
        description: 'It starts within 5 minutes.',
        variant: 'info',
      });
      setReclassifyConfirmOpen(false);
      queryClient.invalidateQueries({ queryKey: ['flow-reclass-status'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Reclassification failed', description: err.message, variant: 'error' });
    },
  });

  if (isLoading) {
    return (
      <div className="rounded-xl border border-border bg-bg-card p-8 text-center text-sm text-text-dim">
        Loading display & flow settings…
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pb-12">
      {/* Display & Public Kiosk */}
      <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="border-b border-border pb-3">
          <h2 className="text-sm font-semibold text-text">Display, Timezone & Health Cadence</h2>
          <p className="text-xs text-text-dim mt-0.5">
            Controls console timezone rendering, public status board options, and background system health refresh.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <Field
              label="Display Timezone"
              error={timezoneInvalid}
              hint={
                timezoneInvalid
                  ? undefined
                  : 'Every timestamp in the console is shown in this zone, for every user.'
              }
            >
              <select
                value={timezoneDraft}
                onChange={(e) => setDraft((p) => ({ ...p, display_timezone: e.target.value }))}
                className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-text"
              >
                {timezoneChoices.map((tz) => (
                  <option key={tz.value} value={tz.value}>
                    {tz.label}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div>
            <Field
              label="Health Refresh Interval (15-3600s)"
              hint="How often the system-health snapshot is rebuilt in the background (blank = 60 s). It is a multi-second aggregation over the largest tables, so short intervals cost real I/O; it is skipped while nobody has the dashboard open."
            >
              <input
                type="number"
                min={15}
                max={3600}
                value={draft.dashboard_health_refresh_seconds ?? '60'}
                onChange={(e) =>
                  setDraft((p) => ({ ...p, dashboard_health_refresh_seconds: e.target.value }))
                }
                className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text"
              />
            </Field>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <Field label="Public Board Refresh (s)">
              <input
                type="number"
                min={10}
                max={3600}
                value={draft.public_refresh_interval ?? '30'}
                onChange={(e) => setDraft((p) => ({ ...p, public_refresh_interval: e.target.value }))}
                className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text"
              />
            </Field>
          </div>
          <div className="flex flex-col justify-end gap-2">
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={draft.public_show_vpn === 'true'}
                onChange={(e) =>
                  setDraft((p) => ({ ...p, public_show_vpn: e.target.checked ? 'true' : 'false' }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Show VPN Status on Public Board
            </label>
            <label className="flex items-center gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={draft.public_show_connections === 'true'}
                onChange={(e) =>
                  setDraft((p) => ({
                    ...p,
                    public_show_connections: e.target.checked ? 'true' : 'false',
                  }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
              Show WAN Connections on Public Board
            </label>
          </div>
        </div>
      </div>

      {/* Flow Classification & Normalize Backfill */}
      <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="border-b border-border pb-3 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-text">
              Internal Network Flow Classification
            </h2>
            <p className="text-xs text-text-dim mt-0.5">
              Flows between one of your networks and the internet are Outbound or Inbound; flows
              between two of yours are Internal. Private ranges (10/8, 172.16/12, 192.168/16,
              CGNAT, link-local, ULA) always count as yours. Changes apply to new traffic at once;
              older history keeps the rule it was recorded under until you reapply.
            </p>
          </div>
          <button
            type="button"
            disabled={reclassifyMutation.isPending}
            onClick={() => setReclassifyConfirmOpen(true)}
            className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            <RefreshCw className="h-3.5 w-3.5 text-accent" />
            Reclassify History
          </button>
        </div>

        <label className="flex items-center gap-2 text-xs text-text">
          <input
            type="checkbox"
            checked={draft.flow_internal_auto !== 'false'}
            onChange={(e) =>
              setDraft((p) => ({ ...p, flow_internal_auto: e.target.checked ? 'true' : 'false' }))
            }
            className="h-4 w-4 rounded accent-accent"
          />
          Also derive your networks from the monitored devices (interface addresses and subnets)
        </label>

        {reclassText && (
          <p role="status" className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
            {reclassText}
          </p>
        )}
        {/* Judged on the SAVED list, once it is known (an unloaded list reads empty). */}
        {settingsList !== undefined &&
          flowReclassNeedsNetworks(reclassStatus, serverMap.flow_internal_networks ?? '') && (
            <p
              data-testid="flow-reclass-empty-hint"
              className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text"
            >
              {FLOW_RECLASS_EMPTY_LIST_HINT}
            </p>
          )}

        <div>
          <Field
            label="Your public networks (comma or newline separated)"
            hint="Private ranges always count, so list your PUBLIC ranges here. IPv6 ranges must be listed by hand."
          >
            <textarea
              rows={3}
              value={draft.flow_internal_networks ?? ''}
              onChange={(e) => setDraft((p) => ({ ...p, flow_internal_networks: e.target.value }))}
              placeholder="203.0.113.0/24, 2001:db8:100::/48"
              className="w-full rounded-md border border-border bg-bg-panel p-2.5 text-xs font-mono text-text focus:border-accent focus:outline-hidden"
            />
          </Field>
        </div>

        {/*
          The networks in effect NOW.

          The list is READ-ONLY: it is what the classifier actually uses,
          which is not only what was typed above. Everything derived from a
          device is in it too - the device's own address, its subnet and its
          management address - with the source and the device named, so a
          provider segment that was auto-derived into "internal" is visible
          instead of silently swallowing the outbound detectors.
        */}
        <div className="rounded-lg border border-border bg-bg-panel p-3">
          <div className="text-xs font-semibold text-text">
            In effect now
            {effectiveNetworks.length > 0 && (
              <span className="ml-1.5 font-mono text-[11px] font-normal text-text-faint">
                ({effectiveNetworks.length})
              </span>
            )}
          </div>
          {internalNetworksLoading ? (
            <div className="mt-1 text-[11px] text-text-faint">Loading the networks in effect…</div>
          ) : internalNetworksError ? (
            <p role="alert" className="mt-1 text-[11px] text-sig-crit-text">
              Could not load the networks in effect.{' '}
              <button
                type="button"
                onClick={() => void refetchInternalNetworks()}
                className="rounded border border-sig-crit/40 bg-bg-panel px-1.5 py-0.5 font-semibold"
              >
                Retry
              </button>
            </p>
          ) : effectiveNetworks.length === 0 ? (
            <p className="mt-1 text-[11px] text-text-dim">
              Only the private ranges count as yours right now.
            </p>
          ) : (
            <>
              <p className="mt-0.5 text-[11px] text-text-faint">
                If a provider segment appears here (a WAN interface with a wide mask), turn off
                deriving from devices and list your ranges instead.
              </p>
              <ul className="mt-1.5 space-y-0.5">
                {effectiveNetworks.map((net, i) => (
                  <li key={`${net.cidr}-${i}`} className="text-[11px] text-text-dim">
                    <code className="font-mono text-text">{net.cidr}</code>{' '}
                    <span className="text-text-faint">
                      {describeFlowSource(net.source)}
                      {net.device ? ` · ${net.device}` : ''}
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>

        <div className="pt-3 border-t border-border flex items-center justify-between">
          <div>
            <div className="text-xs font-semibold text-text">Normalized Event Backfill</div>
            <div className="text-[11px] text-text-dim">
              Status:{' '}
              <span className="font-mono">
                {backfillUnavailable ? 'unavailable' : backfillStatus?.status || 'idle'}
              </span>
              {backfillUnavailable ? (
                <button
                  type="button"
                  onClick={() => void refetchBackfill()}
                  className="ml-1.5 rounded border border-border bg-bg-panel px-1.5 py-0.5 text-[10px] font-semibold text-text"
                >
                  Retry
                </button>
              ) : null}
              {backfillStatus?.rows_scanned != null ? (
                <span className="font-mono text-text-faint">
                  {' '}
                  · {backfillStatus.rows_scanned} scanned /{' '}
                  {backfillStatus.rows_written ?? 0} written
                </span>
              ) : null}
            </div>
            {backfillStatus?.error ? (
              <div className="mt-1 text-[11px] text-sig-crit-text">{backfillStatus.error}</div>
            ) : null}
            {backfillStatus?.hint ? (
              <div className="mt-1 text-[11px] text-text-faint">{backfillStatus.hint}</div>
            ) : null}
            {backfillStatus?.history && backfillStatus.history.length > 0 ? (
              <div className="mt-1.5">
                <div className="text-[10px] uppercase tracking-wider text-text-faint">
                  Recent runs
                </div>
                <ul className="mt-0.5 space-y-0.5">
                  {backfillStatus.history.slice(0, 5).map((h, i) => (
                    <li key={h.id ?? i} className="font-mono text-[10px] text-text-faint">
                      {h.status ?? 'unknown'}
                      {h.finished_at ? ` · ${formatDateTime(h.finished_at)}` : ''}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
            {backfillStatus?.resumable ? (
              <button
                type="button"
                onClick={() => setBackfillResumeOpen(true)}
                title="Continue the stopped job from where it stopped"
                className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
              >
                <Lock className="h-3.5 w-3.5 text-accent" />
                Resume
              </button>
            ) : null}
            {backfillCancellable ? (
              <button
                type="button"
                onClick={() => setBackfillCancelOpen(true)}
                className="rounded-md border border-sig-crit/30 bg-sig-crit/10 px-3 py-1.5 text-xs font-medium text-sig-crit-text hover:bg-sig-crit/20"
              >
                Cancel backfill
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => setBackfillAuthOpen(true)}
              disabled={backfillActive}
              title={backfillActive ? 'A backfill job is already active' : undefined}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover disabled:opacity-40"
            >
              <Lock className="h-3.5 w-3.5 text-accent" />
              Start Backfill
            </button>
          </div>
        </div>
      </div>

      <StepUpAuthDialog
        open={backfillAuthOpen}
        onOpenChange={setBackfillAuthOpen}
        title="Start Normalized Event Backfill"
        description="Re-parses historical raw syslog rows into net_events and sec_events. Enter your admin password to confirm."
        confirmLabel="Start Backfill"
        // The server re-checks the 2FA code too when the account has 2FA.
        totpEnabled={sessionMe?.totp_enabled}
        onConfirm={async ({ password, totp_code }) => {
          await apiFetch('/admin/api/normalize/backfill', {
            method: 'POST',
            body: { password, totp_code },
          });
          toast({ title: 'Backfill job started', variant: 'success' });
          queryClient.invalidateQueries({ queryKey: ['normalize-backfill'] });
        }}
      />

      <StepUpAuthDialog
        open={backfillResumeOpen}
        onOpenChange={setBackfillResumeOpen}
        title="Resume Normalized Event Backfill"
        description="Continues the stopped job from its cursor. The disk headroom is checked again over what is left. Enter your admin password to confirm."
        confirmLabel="Resume Backfill"
        totpEnabled={sessionMe?.totp_enabled}
        onConfirm={async ({ password, totp_code }) => {
          try {
            await apiFetch('/admin/api/normalize/backfill/resume', {
              method: 'POST',
              body: { password, totp_code },
            });
          } finally {
            // A refusal (another job active, no longer resumable) changes
            // what the panel should offer, so the status is re-read either way.
            queryClient.invalidateQueries({ queryKey: ['normalize-backfill'] });
          }
          toast({ title: 'Backfill resumed', variant: 'success' });
        }}
      />

      <ConfirmDialog
        open={backfillCancelOpen}
        onOpenChange={setBackfillCancelOpen}
        title="Cancel the backfill?"
        description="A queued job is cancelled at once; a running or paused job stops after its current batch. The cursor is kept, so the job can be resumed later."
        confirmLabel="Cancel backfill"
        cancelLabel="Keep running"
        destructive
        pending={cancelBackfillMutation.isPending}
        onConfirm={() => cancelBackfillMutation.mutate()}
      />

      <ConfirmDialog
        open={reclassifyConfirmOpen}
        onOpenChange={setReclassifyConfirmOpen}
        title="Reapply the classification to history?"
        description="Re-classifies all stored flow history with the current networks. This rewrites most flow rows in the background — hours of work on a large database, run a couple of minutes at a time. A run already in progress restarts from the beginning."
        confirmLabel="Reapply"
        pending={reclassifyMutation.isPending}
        onConfirm={() => reclassifyMutation.mutate()}
      />

      <StickySaveBar
        isDirty={dirtyKeys.length > 0}
        dirtyCount={dirtyKeys.length}
        isSaving={saveMutation.isPending}
        onSave={() => saveMutation.mutate()}
        onDiscard={() => setDraft(serverMap)}
        summaryText={timezoneInvalid ?? undefined}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 4: EMAIL REPORTS
// ============================================================================
const REPORT_KEYS = [
  'report_daily_enabled',
  'report_daily_time',
  'report_weekly_enabled',
  'report_weekly_day',
  'report_recipients',
  'report_timezone',
  'report_email_theme',
] as const;

function EmailReportsSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: me } = useSession();
  /*
   * The schedule lives in the settings list, which is admin-only on the
   * server. A non-admin does not request it (it would only 403): they keep
   * the preview, the exports and - for operators - "Send now", and the
   * schedule is shown disabled.
   */
  const scheduleGate = roleGate(me?.role, 'admin');
  const sendGate = roleGate(me?.role, 'operator');
  const { theme: appTheme } = useTheme();

  const {
    data: settingsList,
    isError: settingsError,
    refetch: refetchSettings,
  } = useQuery({
    queryKey: ['settings'],
    queryFn: () => apiFetch<SystemSetting[] | null>('/admin/api/settings'),
    enabled: scheduleGate.allowed,
  });

  const serverMap = useMemo(() => {
    /*
     * What is IN EFFECT when no row is stored - the server's own defaults
     * (REPORT_DAILY_TIME 07:00, REPORT_TIMEZONE UTC, a missing theme is
     * light). Only changed keys are saved, so a made-up fallback here would
     * stay on screen as a time, a zone and a theme that are not in effect.
     */
    const m: Record<string, string> = {
      report_daily_enabled: 'false',
      report_daily_time: '07:00',
      report_weekly_enabled: 'false',
      report_weekly_day: 'monday',
      report_recipients: '',
      report_timezone: 'UTC',
      report_email_theme: 'light',
    };
    for (const s of settingsList ?? []) {
      // A stored BLANK means "use the default", exactly like a missing row.
      if ((REPORT_KEYS as readonly string[]).includes(s.key) && (s.value ?? '') !== '') {
        m[s.key] = s.value;
      }
    }
    return m;
  }, [settingsList]);

  const [draft, setDraft] = useState<Record<string, string>>({});
  // The preview's own parameters. The server takes `period`, `theme` and
  // `layout`; without them the preview is always the daily dark web one.
  const [previewPeriod, setPreviewPeriod] = useState<ReportPeriod>('daily');
  // The preview follows the console's Day/Night theme until a theme is picked.
  const [pickedPreviewTheme, setPickedPreviewTheme] = useState<ReportTheme | null>(null);
  const appReportTheme: ReportTheme = appTheme === 'light' ? 'light' : 'dark';
  const previewTheme: ReportTheme = pickedPreviewTheme ?? appReportTheme;
  const [previewLayout, setPreviewLayout] = useState<ReportLayout>('web');

  /*
   * The report is built inline, and rebuilt when
   * the period, theme or layout changes - after a short pause, so stepping
   * through the choices builds once. `applied` is the choice the build is
   * for; the controls above may run ahead of it for that pause.
   */
  const wanted: ReportChoice = useMemo(
    () => ({ period: previewPeriod, theme: previewTheme, layout: previewLayout }),
    [previewPeriod, previewTheme, previewLayout],
  );
  const [applied, setApplied] = useState<ReportChoice>(wanted);
  useEffect(() => {
    if (sameReportChoice(wanted, applied)) return undefined;
    const timer = window.setTimeout(() => setApplied(wanted), REPORT_PREVIEW_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [wanted, applied]);

  const previewKey = ['report-preview', applied.period, applied.theme, applied.layout] as const;
  const previewQuery = useQuery({
    queryKey: previewKey,
    // PreviewReport answers {subject, html} in the envelope. The signal makes
    // Cancel (and leaving the tab) really stop the fleet-wide build.
    queryFn: async ({ signal }) => {
      const res = await apiFetch<{ subject?: string; html?: string } | null>(
        reportPreviewPath(applied),
        { signal },
      );
      if (!res?.html) throw new Error('The server returned an empty report');
      return { html: res.html, period: applied.period };
    },
    // The previous report stays on screen under the overlay while the next
    // one builds; the build is expensive, so it is not repeated on focus.
    placeholderData: keepPreviousData,
    staleTime: 5 * 60_000,
    refetchOnWindowFocus: false,
    retry: false,
  });
  const previewLoad = useFilterLoad({
    query: previewQuery,
    queryKey: previewKey,
    filters: applied,
    // Cancel / failure: the controls go back to the report on screen.
    restore: (choice) => {
      setPreviewPeriod(choice.period);
      setPreviewLayout(choice.layout);
      // Still "follow the console theme" when that is what the shown report has.
      setPickedPreviewTheme((picked) =>
        picked === null && choice.theme === appReportTheme ? null : choice.theme,
      );
      setApplied(choice);
    },
    what: 'report',
    label: 'Building the report…',
  });
  const shownReport = previewLoad.data;
  // The shared overlay covers a CHANGE of choice; the first build and a
  // Rebuild of the same choice are just as long, so every build is covered
  // and cancellable (nothing refetches in the background).
  const firstBuild = previewQuery.isFetching && !shownReport;
  const previewHost = useRef<HTMLDivElement | null>(null);
  const previewFrame = useRef<HTMLIFrameElement | null>(null);
  const [frameHeight, setFrameHeight] = useState(reportFrameHeight(0));
  const measureFrame = useCallback(() => {
    // Same-origin (sandbox allows it, scripts stay off) so the height can be read.
    const doc = previewFrame.current?.contentDocument;
    if (!doc?.documentElement) return;
    setFrameHeight(
      reportFrameHeight(Math.max(doc.documentElement.scrollHeight, doc.body?.scrollHeight ?? 0)),
    );
  }, []);
  useEffect(() => {
    window.addEventListener('resize', measureFrame);
    return () => window.removeEventListener('resize', measureFrame);
  }, [measureFrame]);

  useEffect(() => {
    setDraft(serverMap);
  }, [serverMap]);

  const dirtyKeys = useMemo(() => {
    return REPORT_KEYS.filter((k) => (draft[k] ?? '') !== (serverMap[k] ?? ''));
  }, [draft, serverMap]);
  const reportTimezoneInvalid = dirtyKeys.includes('report_timezone')
    ? timezoneError(draft.report_timezone)
    : null;

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (reportTimezoneInvalid) throw new Error(reportTimezoneInvalid);
      const payload: SystemSetting[] = dirtyKeys.map((key) => ({
        key,
        value: draft[key] ?? '',
        category: 'reports',
      }));
      return apiFetch('/admin/api/settings', { method: 'POST', body: payload });
    },
    onSuccess: () => {
      toast({ title: 'Report schedule saved', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
    },
    onError: (err: Error) => {
      toast({
        title: 'Could not save the report schedule',
        description: err.message,
        variant: 'error',
      });
    },
  });

  /*
   * "Send Now" must send the period the operator picked.
   *
   * `POST /admin/api/reports/send` reads `{"period":"daily|weekly"}` and
   * falls back to `daily` when the field is absent (handlers_reports.go:176).
   * The button used to post no body at all, so a weekly report could never
   * be sent on demand - the operator asked for the weekly digest and got
   * the daily one. It sends the period the preview uses.
   */
  const sendNowMutation = useMutation({
    mutationFn: async (period: 'daily' | 'weekly') =>
      apiFetch('/admin/api/reports/send', { method: 'POST', body: { period } }),
    // The toast names the period that was SENT, not one picked afterwards.
    onSuccess: (_data, period) => {
      toast({
        title: `Executive report sent (${period})`,
        variant: 'success',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Report send failed', description: err.message, variant: 'error' });
    },
  });

  // The exports use the report ON SCREEN (and its period), never a build
  // that is still running or was cancelled.
  const reportOnScreen = (): { html: string; period: ReportPeriod } | null => {
    if (shownReport?.html) return shownReport;
    toast({
      title: 'Load the report first',
      description: 'The preview has not been built yet.',
      variant: 'warning',
    });
    return null;
  };

  /**
   * The PDF export.
   *
   * There is NO server-side PDF: the report HTML carries a print stylesheet,
   * and the PDF is the browser's own print-to-PDF of the preview iframe.
   */
  const exportPdf = () => {
    const report = reportOnScreen();
    if (!report) return;
    const { html } = report;
    // A hidden iframe with the report, printed and removed. Printing the
    // visible preview would print the drawer around it.
    const frame = document.createElement('iframe');
    frame.setAttribute('aria-hidden', 'true');
    frame.style.position = 'fixed';
    frame.style.right = '0';
    frame.style.bottom = '0';
    frame.style.width = '0';
    frame.style.height = '0';
    frame.style.border = '0';
    document.body.appendChild(frame);
    const doc = frame.contentDocument;
    if (!doc) {
      frame.remove();
      return;
    }
    doc.open();
    doc.write(html);
    doc.close();
    const print = () => {
      try {
        frame.contentWindow?.focus();
        frame.contentWindow?.print();
      } finally {
        window.setTimeout(() => frame.remove(), 1000);
      }
    };
    // The report's own images have to load before it is printed, or the
    // print comes out with blank charts.
    if (frame.contentWindow?.document.readyState === 'complete') {
      window.setTimeout(print, 250);
    } else {
      frame.onload = () => window.setTimeout(print, 250);
    }
  };

  /**
   * The HTML export.
   *
   * The report downloaded as a file: a Blob of the same HTML the preview
   * renders.
   */
  const exportHtml = () => {
    const report = reportOnScreen();
    if (!report) return;
    const blob = new Blob([report.html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = reportExportName(report.period, new Date());
    // Safari will not download from a detached anchor, and revoking the URL
    // before the download starts aborts it in Firefox.
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  return (
    <div className="space-y-5 pb-12">
      <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-semibold text-text">Scheduled Executive Email Reports</h2>
            <p className="text-xs text-text-dim">
              Automated daily or weekly fleet health, bandwidth, SLA, and alert digest emails.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {/*
              The period the report is built for. It is the SAME value the
              preview renders and the same value "Send Now" emails, so what
              the operator sees is what they send.
            */}
            <FilterSelect
              value={previewPeriod}
              onChange={(e) => setPreviewPeriod(e.target.value as ReportPeriod)}
              aria-label="Report period"
            >
              <option value="daily">Daily (last 24h)</option>
              <option value="weekly">Weekly (last 7d)</option>
            </FilterSelect>
            <FilterSelect
              value={previewTheme}
              onChange={(e) => setPickedPreviewTheme(e.target.value as ReportTheme)}
              aria-label="Report preview theme"
            >
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </FilterSelect>
            <FilterSelect
              value={previewLayout}
              onChange={(e) => setPreviewLayout(e.target.value as ReportLayout)}
              aria-label="Report preview layout"
              title="Web = interactive preview; Email = the exact HTML recipients get, including chart images"
            >
              <option value="web">Web</option>
              <option value="email">Email</option>
            </FilterSelect>
            <button
              type="button"
              disabled={previewQuery.isFetching}
              onClick={() => void previewQuery.refetch()}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover disabled:opacity-50"
            >
              <Eye className="h-3.5 w-3.5 text-accent" />
              Rebuild
            </button>
            <button
              type="button"
              onClick={exportPdf}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
            >
              <FileDown className="h-3.5 w-3.5 text-accent" />
              Export PDF
            </button>
            <button
              type="button"
              onClick={exportHtml}
              className="flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover"
            >
              <FileDown className="h-3.5 w-3.5 text-accent" />
              Export HTML
            </button>
            <button
              type="button"
              disabled={sendNowMutation.isPending || !sendGate.allowed}
              title={sendGate.reason}
              onClick={() => sendNowMutation.mutate(previewPeriod)}
              className="flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              {sendNowMutation.isPending ? 'Sending…' : 'Send Report Now'}
            </button>
          </div>
        </div>

        {!scheduleGate.allowed && me && (
          <p className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-[11px] text-text-dim">
            The report schedule {roleRequirement('admin').toLowerCase()}. You can still preview and
            export the report{sendGate.allowed ? ', and send it now' : ''}.
          </p>
        )}
        {settingsError && (
          <p role="alert" className="rounded-lg border border-sig-crit/30 bg-sig-crit/[0.06] px-3 py-2 text-[11px] text-sig-crit-text">
            Could not load the report schedule, so the values below are the defaults, not the
            saved ones.{' '}
            <button
              type="button"
              onClick={() => void refetchSettings()}
              className="rounded border border-sig-crit/40 bg-bg-panel px-1.5 py-0.5 font-semibold"
            >
              Retry
            </button>
          </p>
        )}

        <fieldset
          disabled={!scheduleGate.allowed || settingsError}
          title={scheduleGate.reason}
          className="space-y-4 disabled:opacity-60"
        >
        <legend className="sr-only">Report schedule</legend>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-lg border border-border bg-bg-panel p-3 space-y-2">
            <label className="flex items-center justify-between text-xs font-semibold text-text">
              <span>Daily Report</span>
              <input
                type="checkbox"
                checked={draft.report_daily_enabled === 'true'}
                onChange={(e) =>
                  setDraft((p) => ({ ...p, report_daily_enabled: e.target.checked ? 'true' : 'false' }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
            </label>
            <input
              type="time"
              aria-label="Daily report time"
              value={draft.report_daily_time ?? '07:00'}
              onChange={(e) => setDraft((p) => ({ ...p, report_daily_time: e.target.value }))}
              className="w-full rounded border border-border bg-bg-card px-2.5 py-1.5 text-xs font-mono text-text"
            />
          </div>

          <div className="rounded-lg border border-border bg-bg-panel p-3 space-y-2">
            <label className="flex items-center justify-between text-xs font-semibold text-text">
              <span>Weekly Report</span>
              <input
                type="checkbox"
                checked={draft.report_weekly_enabled === 'true'}
                onChange={(e) =>
                  setDraft((p) => ({ ...p, report_weekly_enabled: e.target.checked ? 'true' : 'false' }))
                }
                className="h-4 w-4 rounded accent-accent"
              />
            </label>
            <select
              aria-label="Weekly report day"
              value={draft.report_weekly_day ?? 'monday'}
              onChange={(e) => setDraft((p) => ({ ...p, report_weekly_day: e.target.value }))}
              className="w-full rounded border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text"
            >
              {['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'].map((d) => (
                <option key={d} value={d}>
                  {d.charAt(0).toUpperCase() + d.slice(1)}
                </option>
              ))}
            </select>
          </div>

          <div>
            <Field
              label="Report Timezone"
              error={reportTimezoneInvalid}
              hint={reportTimezoneInvalid ? undefined : 'An IANA name, e.g. UTC or Europe/Berlin.'}
            >
              <Input mono
                type="text"
                value={draft.report_timezone ?? 'UTC'}
                onChange={(e) => setDraft((p) => ({ ...p, report_timezone: e.target.value }))}
               
              />
            </Field>
          </div>

          <div>
            <Field label="Email Theme">
              <Select
                value={draft.report_email_theme ?? 'light'}
                onChange={(e) => setDraft((p) => ({ ...p, report_email_theme: e.target.value }))}
               
              >
                <option value="dark">Dark NOC Theme</option>
                <option value="light">Light Theme</option>
              </Select>
            </Field>
          </div>
        </div>

        <div>
          <Field label="Report Recipients (comma-separated emails)">
            <Input mono
              type="text"
              value={draft.report_recipients ?? ''}
              onChange={(e) => setDraft((p) => ({ ...p, report_recipients: e.target.value }))}
              placeholder="noc-leads@example.com, ciso@example.com"
             
            />
          </Field>
        </div>
        </fieldset>
      </div>

      <section
        aria-labelledby="report-preview-heading"
        className="rounded-xl border border-border bg-bg-card p-3 space-y-2"
      >
        <h3 id="report-preview-heading" className="px-1 text-xs font-semibold text-text">
          Report preview
        </h3>
        <LoadNotice notice={previewLoad.notice} />
        <div
          ref={previewHost}
          className="fwmon-load-host relative overflow-hidden rounded-lg border border-border bg-bg-panel"
          data-testid="report-preview"
        >
          {shownReport ? (
            <iframe
              ref={previewFrame}
              title="Report preview"
              srcDoc={shownReport.html}
              onLoad={() => {
                measureFrame();
                // Charts and images settle a moment after load.
                window.setTimeout(measureFrame, 250);
              }}
              style={{ height: frameHeight }}
              className="block w-full border-0"
              // Same-origin only, so the frame can be measured; no scripts,
              // forms, popups or navigation of this page.
              sandbox="allow-same-origin"
            />
          ) : previewLoad.showError ? (
            <div role="alert" className="flex flex-col items-center gap-2 p-10 text-center text-xs text-sig-crit-text">
              <span>
                Could not build the report:{' '}
                {previewQuery.error instanceof Error ? previewQuery.error.message : 'error'}
              </span>
              <button
                type="button"
                onClick={() => void previewQuery.refetch()}
                className="rounded border border-sig-crit/40 bg-bg-panel px-2 py-0.5 font-semibold"
              >
                Retry
              </button>
            </div>
          ) : (
            <p className="p-10 text-center text-xs text-text-dim">
              {previewLoad.notice && !firstBuild ? 'Load cancelled.' : 'Building the report…'}
            </p>
          )}
          <LoadingOverlay
            {...previewLoad.overlay}
            active={previewQuery.isFetching}
            hostRef={previewHost}
          />
        </div>
      </section>

      <StickySaveBar
        isDirty={scheduleGate.allowed && dirtyKeys.length > 0}
        dirtyCount={dirtyKeys.length}
        isSaving={saveMutation.isPending}
        onSave={() => saveMutation.mutate()}
        onDiscard={() => setDraft(serverMap)}
        summaryText={reportTimezoneInvalid ?? undefined}
      />
    </div>
  );
}

// ============================================================================
// SUB-TAB 5: AUDIT LOG
// ============================================================================
const AUDIT_PAGE_SIZE = 50;

interface AuditResponse {
  audit_logs?: AuditLogEntry[] | null;
  total?: number;
}

function AuditLogSubTab() {
  const [searchParams, setSearchParams] = useSearchParams();
  /*
   * The filters live in the URL (`?hours=&actor=&action=`), so a filtered
   * audit view can be bookmarked, shared and reloaded, and Back/Forward
   * walk the filters. The text boxes are typed into locally and committed
   * after a pause, so a half-typed name is not a history entry per letter.
   */
  const filters = useMemo(() => parseAuditUrl(searchParams), [searchParams]);
  const [actorText, setActorText] = useState(filters.actor);
  const [actionText, setActionText] = useState(filters.action);
  const [page, setPage] = useState(0);
  const [selectedEntry, setSelectedEntry] = useState<AuditLogEntry | null>(null);
  const hostRef = useRef<HTMLDivElement | null>(null);

  // A Cancel or a failed load puts the filters back to the rows on screen,
  // page included: the page reset below then lands on that page, not 0.
  const restoringPage = useRef<number | null>(null);

  // Back/Forward (or a pasted link) changed the URL: the boxes follow it.
  useEffect(() => {
    // Only when the URL really differs from the box: a trailing space typed
    // mid-word must not be eaten by the committed (trimmed) value.
    setActorText((text) => (text.trim() === filters.actor ? text : filters.actor));
    setActionText((text) => (text.trim() === filters.action ? text : filters.action));
    setPage(restoringPage.current ?? 0);
    restoringPage.current = null;
  }, [filters.actor, filters.action, filters.hours]);

  const commit = (next: Partial<typeof filters>) => {
    setSearchParams((current) => writeAuditUrl(current, { ...parseAuditUrl(current), ...next }), {
      replace: true,
    });
  };

  useEffect(() => {
    if (actorText.trim() === filters.actor && actionText.trim() === filters.action) return;
    const timer = window.setTimeout(
      () => commit({ actor: actorText.trim(), action: actionText.trim() }),
      400,
    );
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [actorText, actionText]);

  const offset = page * AUDIT_PAGE_SIZE;
  const queryKey = ['audit-logs', filters.actor, filters.action, filters.hours, page] as const;
  const auditQuery = useQuery({
    queryKey,
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({
        limit: String(AUDIT_PAGE_SIZE),
        offset: String(offset),
        hours: filters.hours,
      });
      if (filters.actor) params.set('actor', filters.actor);
      if (filters.action) params.set('action', filters.action);
      return apiFetch<AuditResponse | AuditLogEntry[] | null>(
        `/admin/api/audit?${params.toString()}`,
        { signal },
      );
    },
    // A filter change keeps the previous rows on screen under the overlay
    // instead of blanking the table.
    placeholderData: keepPreviousData,
  });
  const { isLoading, error, isFetching, refetch } = auditQuery;
  const auditLoad = useFilterLoad({
    query: auditQuery,
    queryKey,
    filters: { ...filters, page },
    restore: (f) => {
      const changed =
        f.actor !== filters.actor || f.action !== filters.action || f.hours !== filters.hours;
      if (changed) {
        restoringPage.current = f.page;
        commit({ actor: f.actor, action: f.action, hours: f.hours });
      } else {
        setPage(f.page);
      }
    },
    what: 'audit log',
    label: 'Loading audit entries…',
  });
  const auditRes = auditLoad.data;

  const logs: AuditLogEntry[] = useMemo(() => {
    if (Array.isArray(auditRes)) return auditRes;
    return auditRes?.audit_logs ?? [];
  }, [auditRes]);
  const auditTotal: number = Array.isArray(auditRes)
    ? // Bare-array fallback: we cannot know the true total, so advertise one
      // more row when the page is full instead of disabling Next.
      offset + logs.length + (logs.length === AUDIT_PAGE_SIZE ? 1 : 0)
    : Number(auditRes?.total ?? logs.length) || 0;

  const chips: FilterChip[] = auditFilterChips(filters).map((chip) => ({
    key: chip.key,
    label: chip.label,
    onRemove: () => commit({ [chip.key]: DEFAULT_AUDIT_FILTERS[chip.key] }),
  }));

  const columns = useMemo<ColumnDef<AuditLogEntry, unknown>[]>(
    () => [
      {
        accessorKey: 'created_at',
        header: 'Time',
        cell: ({ row }) => (
          <span
            className="font-mono text-xs text-text-dim"
            title={formatRelativeTime(row.original.created_at)}
          >
            {formatDateTime(row.original.created_at)}
          </span>
        ),
      },
      {
        accessorKey: 'actor',
        header: 'Actor',
        cell: ({ row }) => (
          <span className="font-semibold text-text">{row.original.actor}</span>
        ),
      },
      {
        accessorKey: 'action',
        header: 'Action',
        cell: ({ row }) => (
          <div className="font-mono text-xs">
            <span className="font-semibold text-accent-text">{row.original.method}</span>{' '}
            <span className="text-text">{row.original.action}</span>
          </div>
        ),
      },
      {
        accessorKey: 'target',
        header: 'Target params',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim">{row.original.target || '—'}</span>
        ),
      },
      {
        accessorKey: 'ip_address',
        header: 'Source IP',
        cell: ({ row }) => <span className="font-mono text-xs text-text-dim">{row.original.ip_address}</span>,
      },
      {
        accessorKey: 'status',
        header: 'Status',
        cell: ({ row }) => (
          <span
            className={cn(
              'rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold',
              row.original.status < 400
                ? 'bg-sig-ok/15 text-sig-ok-text'
                : 'bg-sig-crit/15 text-sig-crit-text'
            )}
          >
            {row.original.status}
          </span>
        ),
      },
    ],
    []
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-text">Admin Mutation Audit Trail</h2>
          <p className="text-xs text-text-dim">
            Every authenticated admin POST/PUT/PATCH/DELETE action is recorded with actor, IP, and payload summary.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            value={actorText}
            onChange={(e) => setActorText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') commit({ actor: actorText.trim(), action: actionText.trim() });
            }}
            placeholder="Filter by username..."
            aria-label="Filter by actor"
            className="rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs text-text"
          />
          <input
            type="search"
            value={actionText}
            onChange={(e) => setActionText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') commit({ actor: actorText.trim(), action: actionText.trim() });
            }}
            placeholder="Filter by route..."
            aria-label="Filter by action route"
            className="rounded-md border border-border bg-bg-card px-3 py-1.5 font-mono text-xs text-text"
          />
          <div
            role="group"
            aria-label="Audit time range"
            className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1"
          >
            {AUDIT_RANGES.map((r) => (
              <button
                key={r.value}
                type="button"
                aria-pressed={filters.hours === r.value}
                onClick={() => commit({ hours: r.value })}
                className={cn(
                  'rounded px-2 py-1 font-mono text-[11px] font-medium',
                  filters.hours === r.value
                    ? 'bg-accent text-on-accent'
                    : 'text-text-dim hover:text-text',
                )}
              >
                {r.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => void refetch()}
            disabled={isFetching}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-[11px] text-text-dim hover:text-text disabled:opacity-50"
          >
            <RefreshCw className={cn('h-3 w-3', isFetching && 'animate-spin motion-reduce:animate-none')} />
            Refresh
          </button>
        </div>
      </div>

      {/* The active filters at a glance, each removable on its own. */}
      <FilterChips chips={chips} onClearAll={() => commit(DEFAULT_AUDIT_FILTERS)} />

      <LoadNotice notice={auditLoad.notice} />

      <div className="fwmon-load-host" ref={hostRef}>
        <ResponsiveDataView
          data={logs}
          columns={columns}
          isLoading={isLoading}
          isError={auditLoad.showError}
          error={error}
          onRetry={() => void refetch()}
          onRowClick={(row) => setSelectedEntry(row)}
          emptyTitle="No audit entries matching filter."
          renderMobileCard={(entry) => (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-xs text-text">{entry.actor}</span>
                <span className="font-mono text-[11px] text-text-dim">
                  {formatDateTime(entry.created_at)}
                </span>
              </div>
              <div className="font-mono text-xs text-accent-text">
                {entry.method} {entry.action}
              </div>
              {entry.target && (
                <div className="font-mono text-[11px] text-text-dim">{entry.target}</div>
              )}
            </div>
          )}
        />
        <LoadingOverlay {...auditLoad.overlay} hostRef={hostRef} />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[11px] text-text-dim">
          {logs.length === 0
            ? `0 of ${auditTotal}`
            : `${offset + 1}–${offset + logs.length} of ${auditTotal}`}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={page === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            Prev
          </button>
          <button
            type="button"
            disabled={offset + logs.length >= auditTotal}
            onClick={() => setPage((p) => p + 1)}
            className="rounded border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>

      <SlideOverDrawer
        open={Boolean(selectedEntry)}
        onOpenChange={(open) => {
          if (!open) setSelectedEntry(null);
        }}
        title="Audit Log Event Inspector"
        subtitle={selectedEntry ? `${selectedEntry.method} ${selectedEntry.action}` : undefined}
      >
        {selectedEntry && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 gap-2 rounded-lg border border-border bg-bg-panel p-3">
              <div>
                <div className="text-text-faint">Actor</div>
                <div className="font-semibold text-text">
                  {selectedEntry.actor}
                  {selectedEntry.actor_id ? (
                    <span className="ml-1.5 font-mono text-[11px] font-normal text-text-faint">
                      id {selectedEntry.actor_id}
                    </span>
                  ) : null}
                </div>
              </div>
              <div>
                <div className="text-text-faint">Source IP</div>
                <div className="font-mono text-text">{selectedEntry.ip_address}</div>
              </div>
              <div>
                <div className="text-text-faint">Timestamp</div>
                <div className="font-mono text-text">{formatDateTime(selectedEntry.created_at)}</div>
              </div>
              <div>
                <div className="text-text-faint">HTTP Status</div>
                <div className="font-mono text-text">{selectedEntry.status}</div>
              </div>
            </div>
            <div>
              <div className="text-xs font-semibold text-text-dim mb-1">Action</div>
              <pre className="rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text overflow-x-auto whitespace-pre-wrap">
                {selectedEntry.method} {selectedEntry.action}
              </pre>
            </div>
            <div>
              <div className="text-xs font-semibold text-text-dim mb-1">Target parameters</div>
              <pre className="rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text overflow-x-auto whitespace-pre-wrap">
                {selectedEntry.target || '(none)'}
              </pre>
            </div>
            {selectedEntry.user_agent ? (
              <div>
                <div className="text-xs font-semibold text-text-dim mb-1">User agent</div>
                <pre className="rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text overflow-x-auto whitespace-pre-wrap">
                  {selectedEntry.user_agent}
                </pre>
              </div>
            ) : null}
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
}

// ============================================================================
// SUB-TAB 6: MY PROFILE, PASSWORD, TOTP 2FA & PASSKEYS
// ============================================================================
function MyProfileSubTab() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { data: me, isPending: mePending, isError: meError } = useSession();
  const [searchParams, setSearchParams] = useSearchParams();
  // `?setup=2fa` is how the sign-in offer hands over to the setup wizard.
  const autoStartMfa = searchParams.get('setup') === '2fa';
  const { availability: passkeys } = usePasskeyConfig();
  /*
   * "Also remove all my passkeys" - ticked by default, as on the server (an
   * absent flag means remove). After a suspected compromise the password
   * AND every passkey have to go in one step; an operator who only rotates
   * the password unticks it. Shown only when passkeys exist on this server.
   */
  const [removePasskeys, setRemovePasskeys] = useState(true);
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  /*
   * The identity line must not CLAIM a session it does not have.
   *
   * The profile used to fall back to the literal "admin" / "ADMIN" while
   * `/me` was still loading - and forever, if the request failed. A viewer
   * would read "ADMIN" on their own profile. When the session is unknown the
   * field says so instead.
   */
  const identityKnown = !!me;
  const identityHint = identityKnown
    ? undefined
    : meError
      ? 'Session unknown — /me could not be loaded'
      : mePending
        ? 'Loading session…'
        : undefined;

  useEffect(() => {
    if (me) {
      setDisplayName(me.full_name ?? '');
      setEmail(me.email ?? '');
    }
  }, [me]);

  const updateProfileMutation = useMutation({
    mutationFn: async () =>
      apiFetch('/admin/api/me', {
        method: 'PUT',
        body: { full_name: displayName, email },
      }),
    onSuccess: () => {
      toast({ title: 'Profile updated', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['me'] });
    },
    onError: (err: Error) => {
      toast({ title: 'Update failed', description: err.message, variant: 'error' });
    },
  });

  const changePasswordMutation = useMutation({
    mutationFn: async () =>
      apiFetch('/admin/api/settings/password', {
        method: 'POST',
        body: {
          current_password: currentPassword,
          new_password: newPassword,
          // The handler treats an ABSENT remove_passkeys as TRUE, so the
          // choice is always sent explicitly.
          remove_passkeys: passkeys === 'disabled' ? false : removePasskeys,
        },
      }),
    onMutate: () => {
      // The change ends every session, this one included. Hold the automatic
      // redirect so the result can be READ before the sign-in page loads.
      setSuppressAuthRedirect(true);
    },
    onSuccess: (data) => {
      const serverMessage =
        data && typeof data === 'object' && typeof (data as { message?: unknown }).message === 'string'
          ? (data as { message: string }).message
          : 'Password changed successfully. Please log in again.';
      toast({
        title: 'Password updated',
        description: `${serverMessage} ${
          passkeys === 'disabled'
            ? ''
            : removePasskeys
              ? 'Your passkeys were removed.'
              : 'Your passkeys were kept.'
        } Taking you to the sign-in page…`,
        variant: 'success',
        sticky: true,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      // The change ended every session, this one included. Signing in with
      // the new password returns to this profile page, where the operator
      // was working on their own account (and may go on to 2FA or passkeys);
      // nothing here repeats the change, so coming back is harmless.
      window.setTimeout(() => {
        window.location.href = loginUrlFor(window.location);
      }, 1800);
    },
    onError: (err: Error) => {
      setSuppressAuthRedirect(false);
      toast({ title: 'Password change failed', description: err.message, variant: 'error' });
    },
  });

  /*
   * The confirmation must MATCH before the change is sent.
   *
   * A typo in the new password ends every session of the account
   * (handlers_auth.go bumps the token version) and the operator is locked
   * out. So the field is asked for twice and the two values are compared
   * before anything is sent.
   */
  const confirmProvided = confirmPassword.length > 0;
  const passwordsMatch = newPassword.length > 0 && newPassword === confirmPassword;
  const confirmError =
    confirmProvided && !passwordsMatch ? 'The new passwords do not match.' : null;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      {/* Profile & Password */}
      <div className="space-y-5">
        <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-text">My Operator Profile</h2>
          <p className="text-[11px] text-text-faint">
            Member since {formatDate(me?.created_at)}
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <Field
                label="Username"
                hint={
                  identityHint ??
                  'Usernames are permanent — they identify you in the audit log.'
                }
              >
                <input
                  type="text"
                  disabled
                  value={identityKnown ? me.username : '—'}
                  aria-label="Username"
                  className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text-dim"
                />
              </Field>
            </div>
            <div>
              <Field
                label="Assigned Role"
                hint={identityHint}
              >
                <input
                  type="text"
                  disabled
                  value={identityKnown ? me.role.toUpperCase() : '—'}
                  aria-label="Assigned role"
                  className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-accent"
                />
              </Field>
            </div>
            <div>
              <Field label="Display Name">
                <Input  className="px-3 py-1.5"
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  
                />
              </Field>
            </div>
            <div>
              <Field label="Email">
                <Input  className="px-3 py-1.5"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  
                />
              </Field>
            </div>
          </div>
          <div className="flex justify-end">
            <Button  className="px-4"
              type="button"
              disabled={updateProfileMutation.isPending}
              onClick={() => updateProfileMutation.mutate()}
              
            >
              Save Profile
            </Button>
          </div>
        </div>

        <div className="rounded-xl border border-border bg-bg-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-text">Rotate Password</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <Field label="Current Password">
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                  className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text"
                />
              </Field>
            </div>
            <div>
              <Field label="New Password" hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text"
                />
              </Field>
            </div>
            <div className="sm:col-span-2">
              <Field
                label="Confirm New Password"
                error={confirmError}
                hint={
                  confirmError
                    ? undefined
                    : 'Type the new password again. A password change ends every session on this account.'
                }
              >
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  aria-invalid={confirmError ? true : undefined}
                  className="w-full rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-mono text-text"
                />
              </Field>
            </div>
          </div>
          {passkeys !== 'disabled' && (
            <label className="flex items-start gap-2 text-xs text-text">
              <input
                type="checkbox"
                checked={removePasskeys}
                onChange={(e) => setRemovePasskeys(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0 rounded accent-accent"
              />
              <span>
                Also remove all my passkeys
                <span className="block text-[11px] text-text-faint">
                  Leave this ticked if the password may have been exposed. Untick it for a routine
                  rotation to keep signing in with your passkeys.
                </span>
              </span>
            </label>
          )}
          <div className="flex justify-end">
            <Button  className="px-4"
              type="button"
              disabled={
                !currentPassword ||
                newPassword.length < MIN_PASSWORD_LENGTH ||
                !passwordsMatch ||
                changePasswordMutation.isPending
              }
              onClick={() => changePasswordMutation.mutate()}
            >
              Update Password
            </Button>
          </div>
        </div>
      </div>

      <div className="space-y-5">
        <TwoFactorCard
          me={me}
          onChanged={() => queryClient.invalidateQueries({ queryKey: ['me'] })}
          autoStart={autoStartMfa}
          onAutoStartConsumed={() =>
            setSearchParams(
              (current) => {
                const next = new URLSearchParams(current);
                next.delete('setup');
                return next;
              },
              { replace: true },
            )
          }
        />
        <PasskeyCard
          me={me}
          onChanged={() => queryClient.invalidateQueries({ queryKey: ['me'] })}
        />
      </div>
    </div>
  );
}
