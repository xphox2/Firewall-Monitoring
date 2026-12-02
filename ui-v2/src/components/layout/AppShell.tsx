import { useEffect, useLayoutEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Shield,
  Search,
  Sun,
  Moon,
  LogOut,
  Menu,
  X,
  ArrowLeftRight,
  UserCheck,
  Server,
  Radio,
  Terminal,
  AlertTriangle,
} from 'lucide-react';
import {
  apiFetch,
  clearCsrfToken,
  hasMinRole,
  type MeResponse,
} from '@/lib/api';
import { cn, formatCompactNumber, setDisplayTimezone } from '@/lib/utils';
import {
  DISPLAY_SETTINGS_QUERY_KEY,
  DISPLAY_TIMEZONE_STORAGE_KEY,
  readDisplayTimezone,
  type DisplaySettings,
} from '@/lib/display-timezone';
import {
  resolveSummaryStatus,
  summaryRefetchInterval,
  summaryVitals,
  type DashboardSnapshot,
} from '@/lib/dashboard-summary';
import { useTheme } from '@/lib/theme';
import { WORKSPACES, resolveV1PathForV2Location } from './navigation';
import { CommandPalette } from './CommandPalette';
import { ForcedPasswordChangeModal } from '@/components/ui/step-up-auth-dialog';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import * as Dialog from '@radix-ui/react-dialog';

export function AppShell() {
  const location = useLocation();
  const navigate = useNavigate();
  const { theme, toggleTheme } = useTheme();
  const [cmdOpen, setCmdOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [forcePasswordModal, setForcePasswordModal] = useState(false);
  // The preview notice is dismissible so it does not eat a row on every page,
  // but the PREVIEW pill stays in the brand header either way.
  const [previewNoticeDismissed, setPreviewNoticeDismissed] = useState(() => {
    try {
      return localStorage.getItem('fwmon-v2-preview-dismissed') === '1';
    } catch {
      return false;
    }
  });

  const dismissPreviewNotice = () => {
    setPreviewNoticeDismissed(true);
    try {
      localStorage.setItem('fwmon-v2-preview-dismissed', '1');
    } catch {
      // storage blocked: the notice simply returns on the next load
    }
  };

  const { data: me } = useQuery({
    queryKey: ['me'],
    queryFn: () => apiFetch<MeResponse>('/admin/api/me'),
    staleTime: 60_000,
  });

  /*
   * The display timezone.
   *
   * `/admin/api/display-settings` answers EVERY role (it is a GET, and the
   * route is not admin-only), so the zone is hydrated once for the whole
   * console - not only for an admin who happened to open System -> Display.
   *
   * The value has to be in hand BEFORE a page renders a timestamp, or the
   * first paint shows the wrong zone and then flips. The pages are held
   * back until this one small query settles (it is the same origin as
   * everything else), so the zone is never wrong on screen.
   */
  const {
    data: displaySettings,
    isPending: displaySettingsPending,
    isError: displaySettingsError,
    refetch: refetchDisplaySettings,
  } = useQuery({
    queryKey: DISPLAY_SETTINGS_QUERY_KEY,
    queryFn: () => apiFetch<DisplaySettings>('/admin/api/display-settings'),
    staleTime: 5 * 60_000,
  });

  /*
   * Another tab changed the zone.
   *
   * setDisplayTimezone writes the storage key, which fires `storage` in
   * every OTHER tab. The stored value is still not trusted - it is only the
   * signal to ask the server again.
   */
  const queryClient = useQueryClient();
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key !== DISPLAY_TIMEZONE_STORAGE_KEY) return;
      void queryClient.invalidateQueries({ queryKey: DISPLAY_SETTINGS_QUERY_KEY });
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [queryClient]);

  useLayoutEffect(() => {
    // A LAYOUT effect, not a passive one: it runs after the DOM is built
    // but BEFORE the browser paints. The page below has already rendered
    // its timestamps with the previous zone, and this bumps the timezone
    // version, which re-renders the tree - synchronously, before the paint.
    // A passive effect would let the wrong zone reach the screen.
    const tz = readDisplayTimezone(displaySettings);
    if (tz) setDisplayTimezone(tz);
  }, [displaySettings]);

  /*
   * How long the pages wait for that zone.
   *
   * The hold-back is bounded: if the request is slow the pages are let
   * through anyway and the zone is corrected the moment it arrives, which
   * is a visible flip but a working page. A blank page that never fills is
   * the worse failure.
   */
  const [timezoneGraceOver, setTimezoneGraceOver] = useState(false);
  useEffect(() => {
    if (!displaySettingsPending) {
      setTimezoneGraceOver(true);
      return;
    }
    const timer = window.setTimeout(() => setTimezoneGraceOver(true), 2000);
    return () => window.clearTimeout(timer);
  }, [displaySettingsPending]);

  const { data: summary, isLoading: summaryLoading, isError: summaryError } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: () => apiFetch<DashboardSnapshot>('/admin/api/dashboard/summary'),
    refetchInterval: (query) => summaryRefetchInterval(query.state.data),
  });

  /*
   * The header vitals read the same snapshot the landing page does.
   *
   * That snapshot is served from a BACKGROUND hub: until the first one is
   * published the endpoint answers `{"status":"computing"}` - a truthy object
   * with none of the fields. Rendering it as data would print "Firewalls:
   * 0 / 0" and "Collectors: 0", which is a claim about the fleet that nobody
   * measured. So the numbers are only shown when a REAL snapshot is on
   * screen; otherwise the rail shows a neutral placeholder.
   */
  const summaryState = resolveSummaryStatus({
    isLoading: summaryLoading,
    isError: summaryError,
    data: summary,
  });
  const vitals = summaryVitals(summary);

  const { data: versionInfo } = useQuery({
    queryKey: ['server-version'],
    queryFn: () => apiFetch<{ version: string }>('/api/version'),
    staleTime: 300_000,
  });

  useEffect(() => {
    if (me?.must_change_password) {
      setForcePasswordModal(true);
    }
  }, [me?.must_change_password]);

  useEffect(() => {
    const onForcePwd = () => setForcePasswordModal(true);
    window.addEventListener('fwmon:password-change-required', onForcePwd);
    return () => window.removeEventListener('fwmon:password-change-required', onForcePwd);
  }, []);

  // Close mobile menu on route change
  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location.pathname, location.search]);

  const handleLogout = async () => {
    try {
      await apiFetch('/admin/api/logout', { method: 'POST' });
    } catch {
      // Ignore error and redirect to login
    } finally {
      clearCsrfToken();
      window.location.href = '/admin/login';
    }
  };

  const onlineDevices = vitals?.online ?? 0;
  const totalDevices = vitals?.total ?? 0;
  const offlineDevices = vitals?.offline ?? 0;
  const activeProbes = vitals?.probesActive ?? 0;
  const staleProbes = vitals?.probesStale ?? 0;
  const syslog24h = vitals?.syslog24h ?? 0;

  const v1EquivalentUrl = resolveV1PathForV2Location(location.pathname, location.search);

  return (
    <div className="min-h-screen bg-bg text-text flex flex-col lg:flex-row">
      {/* Desktop Left Sidebar (>=1024px) */}
      <aside
        aria-label="Primary Workspace Navigation"
        className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-border bg-bg-card z-30 select-none"
      >
        {/* Brand Header */}
        <div className="flex items-center justify-between px-4 h-14 border-b border-border shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent/15 text-accent-text border border-accent/30">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <span className="font-display text-sm font-bold tracking-tight text-text">
                  FIREWALL-MON
                </span>
                <span className="rounded bg-accent/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent-text">
                  V2
                </span>
                <span className="rounded bg-sig-warn/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-sig-warn-text">
                  Preview
                </span>
              </div>
              <div className="font-mono text-[10px] text-text-mute">
                {versionInfo?.version ? `v${versionInfo.version}` : 'NOC Console'}
              </div>
            </div>
          </div>
        </div>

        {/* Quick Cmd+K Trigger */}
        <div className="px-3 pt-3 pb-1">
          <button
            type="button"
            onClick={() => setCmdOpen(true)}
            className="w-full flex items-center justify-between rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-faint hover:border-border-strong hover:text-text transition-colors"
          >
            <span className="flex items-center gap-2">
              <Search className="h-3.5 w-3.5" />
              <span>Jump or search...</span>
            </span>
            <kbd className="rounded bg-bg-card px-1.5 py-0.5 font-mono text-[10px] text-text-mute border border-border">
              ⌘K
            </kbd>
          </button>
        </div>

        {/* 5 Cohesive Workspaces */}
        <nav className="flex-1 overflow-y-auto px-3 py-2 space-y-4">
          {WORKSPACES.map((ws) => {
            const visibleItems = ws.items.filter(
              (it) => !it.minRole || hasMinRole(me?.role, it.minRole),
            );
            if (visibleItems.length === 0) return null;
            return (
              <div key={ws.id}>
                <div className="px-2 mb-1 text-[10px] font-mono font-semibold uppercase tracking-widest text-text-mute">
                  {ws.title}
                </div>
                <div className="space-y-0.5">
                  {visibleItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <NavLink
                        key={item.id}
                        to={item.path}
                        className={({ isActive }) =>
                          cn(
                            'flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors',
                            isActive
                              ? 'bg-accent/15 text-accent-text font-semibold border-l-2 border-accent'
                              : 'text-text-dim hover:bg-bg-hover hover:text-text',
                          )
                        }
                      >
                        <Icon className="h-4 w-4 shrink-0" />
                        <span className="truncate">{item.label}</span>
                      </NavLink>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </nav>

        {/* Sidebar Footer (Theme Switch, User Profile, Logout) */}
        <div className="sidebar-footer shrink-0 border-t border-border p-3 space-y-2 bg-bg-card">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle day or night theme"
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 font-mono text-[11px] uppercase tracking-wider text-text-dim hover:text-text hover:border-border-strong transition-colors"
            >
              {theme === 'dark' ? (
                <>
                  <Moon className="h-3.5 w-3.5 text-accent" />
                  <span>Night</span>
                </>
              ) : (
                <>
                  <Sun className="h-3.5 w-3.5 text-sig-warn-text" />
                  <span>Day</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => navigate('/configuration/system?tab=profile')}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1.5 text-xs text-text-dim hover:text-text"
              title="Account Profile, 2FA & Passkeys"
            >
              <UserCheck className="h-3.5 w-3.5 text-sig-ok-text" />
              <span className="truncate max-w-[75px]">{me?.username || 'admin'}</span>
            </button>
            <button
              type="button"
              onClick={handleLogout}
              aria-label="Log out"
              title="Log out"
              className="inline-flex items-center justify-center rounded-md border border-border bg-bg-panel p-1.5 text-text-faint hover:text-sig-crit-text hover:border-sig-crit/40 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
          <div className="flex items-center justify-end text-[10px] text-text-mute px-1">
            <span className="font-mono uppercase">{me?.role || 'admin'}</span>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-64 pb-16 lg:pb-0">
        {/* Compact Sticky Vitals & Action Header */}
        <header className="sticky top-0 z-20 h-14 border-b border-border bg-bg-card/90 backdrop-blur-md px-3 sm:px-6 flex items-center justify-between gap-3">
          {/* Mobile Brand + Menu Button */}
          <div className="flex items-center gap-2 lg:hidden">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md border border-border bg-bg-panel p-2 text-text-dim hover:text-text"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-1.5">
              <Shield className="h-4 w-4 text-accent" />
              <span className="font-display text-xs font-bold tracking-tight">FW-MON</span>
              <span className="rounded bg-accent/20 px-1 py-0.2 font-mono text-[9px] font-semibold text-accent-text">
                V2
              </span>
              <span className="rounded bg-sig-warn/20 px-1 py-0.2 font-mono text-[9px] font-semibold uppercase text-sig-warn-text">
                Preview
              </span>
            </div>
          </div>

          {/* Live Fleet Vitals Strip */}
          <div
            aria-label="Fleet Vitals"
            className="flex items-center gap-2 sm:gap-4 overflow-x-auto no-scrollbar py-1"
          >
            <button
              type="button"
              onClick={() => navigate('/devices')}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel/70 px-2.5 py-1 text-xs hover:border-border-strong transition-colors shrink-0"
            >
              <Server className={vitals ? 'h-3.5 w-3.5 text-sig-ok-text' : 'h-3.5 w-3.5 text-text-faint'} />
              <span className="text-text-faint hidden sm:inline">Firewalls:</span>
              <span
                className={`font-mono font-semibold tabular-nums ${vitals ? 'text-sig-ok-text' : 'text-text-faint'}`}
              >
                {vitals ? onlineDevices : '—'}
              </span>
              <span className="font-mono text-text-mute">
                {vitals ? `/ ${totalDevices}` : ''}
              </span>
              {vitals && offlineDevices > 0 && (
                <span className="ml-1 rounded bg-sig-crit/15 px-1.5 py-0.2 font-mono text-[10px] font-semibold text-sig-crit-text">
                  {offlineDevices} down
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => navigate('/collectors')}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel/70 px-2.5 py-1 text-xs hover:border-border-strong transition-colors shrink-0"
            >
              <Radio className="h-3.5 w-3.5 text-accent" />
              <span className="text-text-faint">Collectors:</span>
              <span className="font-mono font-semibold text-text tabular-nums">
                {vitals ? activeProbes : '—'}
              </span>
              {vitals && staleProbes > 0 && (
                <span className="ml-1 rounded bg-sig-warn/15 px-1.5 py-0.2 font-mono text-[10px] font-semibold text-sig-warn-text">
                  {staleProbes} stale
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => navigate('/syslog')}
              className="hidden md:inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel/70 px-2.5 py-1 text-xs hover:border-border-strong transition-colors shrink-0"
            >
              <Terminal className="h-3.5 w-3.5 text-text-faint" />
              <span className="text-text-faint">24h Syslog:</span>
              <span className="font-mono font-semibold text-text tabular-nums">
                {vitals ? formatCompactNumber(syslog24h) : '—'}
              </span>
            </button>

            {vitals === null && summaryState !== 'loading' && (
              <span
                className="inline-flex items-center gap-1 rounded bg-sig-warn/15 px-2 py-0.5 text-[11px] text-sig-warn-text"
                title={
                  summaryState === 'computing'
                    ? 'The server is still computing the first health snapshot.'
                    : 'The health snapshot could not be loaded.'
                }
              >
                <AlertTriangle className="h-3 w-3" />
                {summaryState === 'computing' ? 'Computing' : 'Unavailable'}
              </span>
            )}

            {vitals !== null && summaryState === 'stale' && (
              <span
                className="inline-flex items-center gap-1 rounded bg-sig-warn/15 px-2 py-0.5 text-[11px] text-sig-warn-text"
                title="The latest refresh failed, so these numbers may be out of date."
              >
                <AlertTriangle className="h-3 w-3" />
                Stale
              </span>
            )}

            {summary?.partial && (
              <span
                title={`Degraded summary blocks: ${(summary.partial_blocks || []).join(', ')}`}
                className="inline-flex items-center gap-1 rounded bg-sig-warn/15 px-2 py-0.5 text-[11px] text-sig-warn-text"
              >
                <AlertTriangle className="h-3 w-3" />
                Partial
              </span>
            )}

            {/*
              The display timezone could not be read.

              The console falls back to the server's own default zone
              (America/New_York), which is NOT the browser's zone - so the
              timestamps are right for the server and possibly wrong for the
              reader. That is worth saying out loud rather than showing a
              timestamp in a zone nobody chose.
            */}
            {displaySettingsError && (
              <span
                className="inline-flex items-center gap-1 rounded bg-sig-warn/15 px-2 py-0.5 text-[11px] text-sig-warn-text"
                title="The display timezone could not be loaded, so timestamps fall back to the server default."
              >
                <AlertTriangle className="h-3 w-3" />
                Timezone unavailable
                <button
                  type="button"
                  onClick={() => void refetchDisplaySettings()}
                  className="rounded border border-sig-warn/40 bg-bg-panel px-1.5 py-0.5 font-semibold"
                >
                  Retry
                </button>
              </span>
            )}
          </div>

          {/* Right Header Controls: Search + V1/V2 Side-by-Side Switcher */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              aria-label="Search or jump to page"
              className="lg:hidden rounded-md border border-border bg-bg-panel p-1.5 text-text-faint hover:text-text"
            >
              <Search className="h-4 w-4" />
            </button>

            <a
              href={v1EquivalentUrl}
              data-testid="switch-to-v1-link"
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-xs font-medium text-text-dim hover:text-text hover:border-border-strong transition-colors"
              title="Open the current page in the Classic V1 interface"
            >
              <ArrowLeftRight className="h-3.5 w-3.5 text-accent" />
              <span className="hidden sm:inline">Classic V1</span>
              <span className="sm:hidden">V1</span>
            </a>
          </div>
        </header>

        {/* Main Workspace Viewport (Zero Horizontal Overflow) */}
        <main
          id="main-content"
          tabIndex={-1}
          className="flex-1 w-full max-w-[1600px] mx-auto px-3 sm:px-6 py-4 sm:py-6 min-w-0"
        >
          {!previewNoticeDismissed && (
            <div
              role="status"
              className="mb-4 flex items-start gap-2.5 rounded-lg border border-sig-warn/30 bg-sig-warn/[0.06] px-3 py-2"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sig-warn-text" aria-hidden="true" />
              <p className="min-w-0 flex-1 text-[11px] leading-relaxed text-text-dim">
                <strong className="text-text">Preview build.</strong> This console is now at feature
                parity with the classic one. Classic remains the default while the preview is
                evaluated — if anything looks off, switch to{' '}
                {/* The accent TEXT variant, not the accent: this link sits
                    on the banner's tinted background, and the accent on a
                    tint measures 4.4:1 where WCAG AA wants 4.5:1. */}
                <a href={v1EquivalentUrl} className="font-medium text-accent-text hover:underline">
                  Classic V1
                </a>
                .
              </p>
              <a
                href={v1EquivalentUrl}
                className="hidden sm:inline-flex shrink-0 items-center rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text hover:bg-bg-hover"
              >
                Open classic
              </a>
              <button
                type="button"
                onClick={dismissPreviewNotice}
                aria-label="Dismiss preview notice"
                className="shrink-0 rounded p-1 text-text-faint hover:text-text"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
          {/*
            The pages wait for the timezone.

            A page that renders a timestamp before the zone is known shows
            the WRONG zone on the first paint and then flips, which reads as
            a glitch (and is a real reading, in the wrong zone). The query
            is one small GET on the same origin as everything else, so the
            hold-back is momentary - and it is released on failure too, so a
            hiccup never leaves a blank page.
          */}
          {displaySettingsPending && !timezoneGraceOver ? (
            <div
              role="status"
              className="flex min-h-[40vh] items-center justify-center text-xs text-text-faint"
            >
              Loading the console…
            </div>
          ) : (
            <Outlet />
          )}
        </main>
      </div>

      {/* Mobile & Tablet Bottom Bar (<1024px) */}
      <nav
        aria-label="Mobile Workspace Bar"
        className="lg:hidden fixed bottom-0 inset-x-0 z-30 h-14 border-t border-border bg-bg-card/95 backdrop-blur-md grid grid-cols-5 px-1"
      >
        {WORKSPACES.map((ws) => {
          const Icon = ws.icon;
          const firstItem = ws.items[0];
          const isActive = ws.items.some((it) => location.pathname.startsWith(it.path));
          return (
            <button
              key={ws.id}
              type="button"
              onClick={() => navigate(firstItem.path)}
              className={cn(
                'flex flex-col items-center justify-center gap-0.5 text-[10px] font-medium transition-colors',
                isActive ? 'text-accent font-semibold' : 'text-text-faint hover:text-text',
              )}
            >
              <Icon className="h-4 w-4" />
              <span className="truncate max-w-[64px]">{ws.shortTitle}</span>
            </button>
          );
        })}
      </nav>

      {/*
        The mobile navigation drawer.
        It was hand-rolled: no role="dialog", no aria-modal, no focus trap,
        no Escape, no scroll lock — the page behind it stayed scrollable and
        focus walked straight out of the drawer. It is now the shared
        SlideOverDrawer (Radix Dialog), which brings all of that, docked to
        the LEFT edge so it still reads as a menu opening from the side.
      */}
      <SlideOverDrawer
        open={mobileMenuOpen}
        onOpenChange={setMobileMenuOpen}
        title="Navigation"
        side="left"
        footerAlign="start"
        size="md"
        header={
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <Dialog.Title className="flex items-center gap-2 font-display text-sm font-bold text-text">
              <Shield className="h-4 w-4 text-accent" />
              FIREWALL-MON V2
            </Dialog.Title>
            <Dialog.Description className="sr-only">
              Workspace navigation
            </Dialog.Description>
          </div>
        }
        footer={
          <div className="flex w-full items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-md border border-border bg-bg-panel py-1.5 text-xs text-text-dim"
            >
              {theme === 'dark' ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
              <span>{theme === 'dark' ? 'Night Theme' : 'Day Theme'}</span>
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs text-sig-crit-text"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Logout</span>
            </button>
          </div>
        }
      >
        <div className="space-y-4">
          {WORKSPACES.map((ws) => {
            const visibleItems = ws.items.filter(
              (it) => !it.minRole || hasMinRole(me?.role, it.minRole),
            );
            if (visibleItems.length === 0) return null;
            return (
              <div key={ws.id}>
                <div className="px-2 mb-1 text-[10px] font-mono font-semibold uppercase tracking-widest text-text-mute">
                  {ws.title}
                </div>
                <div className="space-y-0.5">
                  {visibleItems.map((item) => {
                    const Icon = item.icon;
                    return (
                      <NavLink
                        key={item.id}
                        to={item.path}
                        onClick={() => setMobileMenuOpen(false)}
                        className={({ isActive }) =>
                          cn(
                            'flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium',
                            'focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent',
                            isActive
                              ? 'bg-accent/15 text-accent-text font-semibold'
                              : 'text-text-dim hover:bg-bg-hover hover:text-text',
                          )
                        }
                      >
                        <Icon className="h-4 w-4 shrink-0" />
                        <span>{item.label}</span>
                      </NavLink>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </SlideOverDrawer>

      {/* Cmd+K Command Palette */}
      <CommandPalette
        open={cmdOpen}
        onOpenChange={setCmdOpen}
        devices={summary?.devices || []}
      />

      {/* Forced First-Login Password Rotation Modal */}
      <ForcedPasswordChangeModal
        open={forcePasswordModal}
        onSuccess={() => setForcePasswordModal(false)}
      />
    </div>
  );
}
