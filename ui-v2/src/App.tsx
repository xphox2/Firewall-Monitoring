import {
  createBrowserRouter,
  Navigate,
  Route,
  RouterProvider,
  Routes,
  useLocation,
  useParams,
  useRouteError,
} from 'react-router';
import { useSyncExternalStore } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '@/lib/theme';
import { getDisplayTimezoneVersion, subscribeDisplayTimezone } from '@/lib/utils';
import { ToastProvider } from '@/components/ui/toast';
import { AppShell } from '@/components/layout/AppShell';
import { RoleRoute } from '@/components/layout/role-route';
import { LeaveGuardBlocker } from '@/components/layout/leave-guard-blocker';
import { OverviewWorkspace } from '@/pages/OverviewWorkspace';
import { StorageWorkspace } from '@/pages/StorageWorkspace';
import { AlertingWorkspace } from '@/pages/AlertingWorkspace';
import { IntegrationsWorkspace } from '@/pages/IntegrationsWorkspace';
import { SystemWorkspace } from '@/pages/SystemWorkspace';
import { DevicesWorkspace } from '@/pages/DevicesWorkspace';
import { CollectorsWorkspace } from '@/pages/CollectorsWorkspace';
import { MaintenanceWorkspace } from '@/pages/MaintenanceWorkspace';
import { TopologyWorkspace } from '@/pages/TopologyWorkspace';
import { EventsWorkspace } from '@/pages/EventsWorkspace';
import { FlowsWorkspace } from '@/pages/FlowsWorkspace';
import { SyslogWorkspace } from '@/pages/SyslogWorkspace';
import { TrapsWorkspace } from '@/pages/TrapsWorkspace';
import { AlertsWorkspace } from '@/pages/AlertsWorkspace';
import { ThreatIntelWorkspace } from '@/pages/ThreatIntelWorkspace';
import { aliasTarget, connectionsAliasTarget, settingsHashTarget } from '@/lib/legacy-routes';

/**
 * The `/connections/<id>` alias.
 *
 * Legacy URLs link straight to one connection (`/admin/connections/<id>`),
 * and such links are still in the wild: a bookmark, a chat message, a
 * ticket. The alias used to drop the id on the floor and land on the
 * connections TAB, so the operator had to hunt for the connection they were
 * looking at.
 *
 * The topology page opens a connection from `?conn=<id>`
 * (TopologyWorkspace.tsx:471), so the id is carried over instead of being
 * discarded.
 */
function ConnectionsAlias() {
  const params = useParams();
  const location = useLocation();
  // The splat is the id (or empty for the bare `/connections` path, whose
  // query - a map focus from a legacy NOC link - is carried over).
  return (
    <Navigate to={connectionsAliasTarget(params['*'], location.search, location.hash)} replace />
  );
}

/**
 * A legacy-URL alias that keeps the query string and the hash.
 *
 * A bare `<Navigate to="…">` replaces the whole location, so
 * `/audit?hours=6&actor=jdoe` or `/noc?…` opened unfiltered.
 */
function Alias({ to }: { to: string }) {
  const location = useLocation();
  return <Navigate to={aliasTarget(to, location.search, location.hash)} replace />;
}

/**
 * The `/settings#<section>` alias.
 *
 * The legacy Settings URL was one page with section anchors (`#access`,
 * `#notifications`, `#reports`, `#display`, `#detection`, `#retention`;
 * `#account` moved to the profile). Those sections are separate workspaces
 * here, so the anchor picks the workspace instead of every link landing on
 * Storage.
 */
function SettingsAlias() {
  const location = useLocation();
  return <Navigate to={aliasTarget(settingsHashTarget(location.hash), location.search)} replace />;
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

const BASENAME = __FWMON_BASE__;

/**
 * The console's routes.
 *
 * They render inside a data router (below) for one reason: react-router's
 * `useBlocker`, which the leave guard needs to stop the browser's Back and
 * Forward buttons while a one-time secret is on screen, works only there.
 * The route table itself stays a `<Routes>` tree under one splat route,
 * which keeps every route and legacy alias exactly as it was.
 *
 * The display timezone is read HERE, not in `App`: the data router renders
 * its route element once, so a re-render of `App` would no longer reach the
 * pages. Re-rendering this component rebuilds the tree, so timestamps that
 * were already on screen follow a new zone without a reload.
 */
function ConsoleRoutes() {
  useSyncExternalStore(subscribeDisplayTimezone, getDisplayTimezoneVersion);
  return (
    <>
      <LeaveGuardBlocker />
      <Routes>
        <Route element={<AppShell />}>
          {/* 1. Monitor */}
          <Route index element={<Navigate to="/overview" replace />} />
          <Route path="dashboard" element={<Navigate to="/overview" replace />} />
          <Route path="overview" element={<OverviewWorkspace />} />
          <Route path="topology" element={<TopologyWorkspace />} />

          {/* 2. Telemetry */}
          <Route path="events" element={<EventsWorkspace />} />
          <Route path="flows" element={<FlowsWorkspace />} />
          <Route path="syslog" element={<SyslogWorkspace />} />
          <Route path="traps" element={<TrapsWorkspace />} />

          {/* 3. Security & Alerts */}
          <Route path="alerts" element={<AlertsWorkspace />} />
          <Route path="threat-intel" element={<ThreatIntelWorkspace />} />

          {/* 4. Infrastructure */}
          <Route path="devices/*" element={<DevicesWorkspace />} />
          <Route path="collectors" element={<CollectorsWorkspace />} />
          <Route path="maintenance" element={<MaintenanceWorkspace />} />

          {/* 5. Configuration */}
          {/* Every role may read the retention windows; the page itself
              keeps the admin-only archive tabs and writes to admins. */}
          <Route path="configuration/storage" element={<StorageWorkspace />} />
          <Route path="config/storage" element={<Alias to="/configuration/storage" />} />
          <Route path="configuration/alerting" element={<AlertingWorkspace />} />
          <Route path="config/alerting" element={<Alias to="/configuration/alerting" />} />
          <Route
            path="configuration/integrations"
            element={
              <RoleRoute minRole="operator">
                <IntegrationsWorkspace />
              </RoleRoute>
            }
          />
          <Route path="config/integrations" element={<Alias to="/configuration/integrations" />} />
          <Route path="configuration/system" element={<SystemWorkspace />} />
          <Route path="config/system" element={<Alias to="/configuration/system" />} />

          {/* Legacy URL aliases under /admin/v2/* */}
          <Route path="settings" element={<SettingsAlias />} />
          <Route path="alerting" element={<Alias to="/configuration/alerting" />} />
          <Route path="alert-policies" element={<Alias to="/configuration/alerting?tab=notification-profiles" />} />
          <Route path="event-rules" element={<Alias to="/configuration/alerting?tab=event-rules" />} />
          <Route path="probes" element={<Alias to="/collectors?tab=probes" />} />
          <Route path="sites" element={<Alias to="/collectors?tab=sites" />} />
          <Route path="connections/*" element={<ConnectionsAlias />} />
          <Route path="ipsec" element={<Alias to="/topology?tab=ipsec" />} />
          <Route path="irc" element={<Alias to="/configuration/integrations?tab=irc" />} />
          <Route path="profile" element={<Alias to="/configuration/system?tab=profile" />} />
          <Route path="reports" element={<Alias to="/configuration/system?tab=reports" />} />
          <Route path="audit" element={<Alias to="/configuration/system?tab=audit" />} />
          <Route path="noc" element={<Alias to="/overview?tab=noc" />} />
          <Route path="*" element={<Navigate to="/overview" replace />} />
        </Route>
      </Routes>
    </>
  );
}

/*
 * A data router wraps its first route in an error boundary of its own, and
 * without an errorElement that boundary shows react-router's bare
 * "Unexpected Application Error!" page. It would stop every crash in the
 * shell or a page before the console's ErrorBoundary (main.tsx), losing the
 * `POST /api/client-error` report, the reload-once recovery for a stale
 * chunk after a deploy, and the console's own error screen. Rethrowing from
 * the errorElement makes the router's boundary fail while rendering its
 * fallback, and React hands the error to the next boundary up: the console's.
 */
function RethrowToConsoleBoundary(): never {
  throw useRouteError();
}

const router = createBrowserRouter(
  [{ path: '*', element: <ConsoleRoutes />, errorElement: <RethrowToConsoleBoundary /> }],
  { basename: BASENAME },
);

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <ToastProvider>
          <RouterProvider router={router} />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}
