// admin-main.js — Main admin page logic extracted from admin.html
(function() {
    'use strict';

    var AC = window.AdminCommon;
    var API_BASE = AC.API_BASE;
    var escapeHtml = AC.escapeHtml;
    var apiFetch = AC.apiFetch;

    var formatDate = AC.formatDate;

    // Expose apiFetch globally for diagram-panels.js interop
    window.apiFetch = apiFetch;

    var currentDevices = [];
    var currentConnections = [];
    var currentVpnMap = {};
    var currentProbes = [];
    var currentSites = [];
    var connRefreshTimer;
    // Device purge jobs (v0.11.243): device_id -> latest job from /purge-jobs.
    // Loaded for admins only (the route is admin-only) and polled while any
    // job is pending/running/cancelling so the PURGING badge shows live counts.
    var purgeJobs = {};
    var purgeJobsTimer;
    var syslogRefreshTimer;
    var syslogOffset = 0;
    // v0.10.212 (bundle A2) — per-analytics-page state. Initialized from URL
    // on first tab activation by wireSyslog/Alerts/TrapsAnalyticsPage(). The
    // `hours` value drives both the stats fetch and is mirrored back to the
    // pill bar via FwmonControls. Sentinel of 0/'' means "default" and is
    // stripped from the URL by FwmonControls.syncURL.
    var analyticsPages = { syslog: null, alerts: null, traps: null, audit: null };
    var alertsOffset = 0;
    var trapsOffset = 0;
    var chartInstances = {};
    var deviceSiteMap = {};

    // Expose globals for diagram-panels.js and other diagram modules
    window.currentConnections = currentConnections;
    window.currentDevices = currentDevices;

    var SEVERITY_NAMES = ['Emergency','Alert','Critical','Error','Warning','Notice','Info','Debug'];

    function severityBadgeClass(sev) {
        if (sev <= 1) return 'emergency';
        if (sev === 2) return 'critical';
        if (sev === 3) return 'error';
        if (sev === 4) return 'warning';
        if (sev === 5) return 'notice';
        if (sev === 6) return 'info';
        return 'debug';
    }

    // Shared utilities imported from admin-common.js
    var connStyle = AC.connStyle;
    var matchMethodBadge = AC.matchMethodBadge;
    var typeBadgeHtml = AC.typeBadgeHtml;
    var formatBytes = AC.formatBytes;

    function formatBps(bps) {
        if (!bps || bps <= 0) return '0 bps';
        if (bps < 1) return bps.toFixed(2) + ' bps';
        var units = ['bps','Kbps','Mbps','Gbps','Tbps'];
        var i = Math.floor(Math.log(bps) / Math.log(1000));
        if (i < 0) i = 0;
        if (i >= units.length) i = units.length - 1;
        return (bps / Math.pow(1000, i)).toFixed(1) + ' ' + units[i];
    }

    var formatNum = AC.formatNum;
    // Alert types raised by the Firewall-Mon server about itself (device 0):
    // its own disk volumes and its raw archive. Their rows carry no device.
    var SERVER_ALERT_TYPES = {
        SERVER_DISK_HIGH: true, FLOW_SUMMARY_STALLED: true, ARCHIVE_LAG: true, ARCHIVE_NEEDS_ATTENTION: true,
        ARCHIVE_SEAL_OVERDUE: true, RETENTION_HELD: true, ARCHIVE_UNSETTLED_LONG: true, ARCHIVE_GATE_UNREADABLE: true
    };

    // ---- Navigation ----
    document.querySelectorAll('.nav-item[data-page]').forEach(function(item) {
        item.addEventListener('click', function() {
            document.querySelectorAll('.nav-item').forEach(function(i) { i.classList.remove('active'); });
            item.classList.add('active');
            document.querySelectorAll('.page').forEach(function(p) { p.classList.remove('active'); });
            var page = item.dataset.page;
            document.getElementById('page-' + page).classList.add('active');
            document.getElementById('page-title').textContent = item.textContent.trim();
            history.pushState(null, '', '/admin/' + (page === 'dashboard' ? '' : page));
            if (page !== 'connections') stopConnRefresh();
            if (page !== 'devices') stopPurgePolling();
            loadPageData(page);
        });
    });

    // ---- Search/filter loading (v0.11.271) ----
    //
    // runFilterLoad runs a page's search/filter request under the loading
    // overlay (AdminCommon.chartLoad) mounted on the results area — never over
    // the filter controls — with Cancel. The newest request wins; a superseded
    // one is silent. A user Cancel keeps the results on screen, puts the
    // previous query back in the controls (opts.prev, from attachAnalyticsPage)
    // and says so, with Retry. Nothing on the page state (offsets, selection)
    // changes until a result arrives: onOK is the only place that does.
    //
    // A poll (opts.fromPoll) shows no overlay, never cancels a load the user
    // started (it skips while one is running), and is dropped if the user
    // starts one while it is in flight.
    var filterGen = {};
    // shownQuery[page] is the query whose results are on screen, recorded when
    // a load SUCCEEDS. Cancel restores it — not the previously committed query,
    // which may itself have been superseded or failed and never displayed.
    var shownQuery = {};
    // chartsDrawn[key]: a charts load (key !== page) has drawn at least once.
    // Its Cancel/error notice says "showing the previous results" only then —
    // shownQuery tracks the table, and the first charts load can fail after
    // the table arrived, over empty canvases.
    var chartsDrawn = {};
    // The query a first-page load asks for: the state handed through onChange
    // (the page handle is not assigned yet on a first load), else the handle's
    // committed state. Builders read this, never the DOM, so page 1 and the
    // pages after it are always one query.
    function firstPageQuery(page, opts) {
        if (opts && opts.state) return Object.assign({}, opts.state);
        var ap = analyticsPages[page];
        return (ap && ap.getState) ? ap.getState() : null;
    }
    // Controls that shape a page's query but are not analytics-state keys.
    // They travel with the query snapshot so Cancel/Retry restore them too.
    var PAGE_EXTRAS = {
        alerts: {
            get: function() { var el = document.getElementById('alerts-show-snoozed'); return !!(el && el.checked); },
            set: function(v) { var el = document.getElementById('alerts-show-snoozed'); if (el) el.checked = !!v; }
        }
    };
    function restoreQuery(ap, page, snap) {
        ap.restore(snap);
        if (PAGE_EXTRAS[page] && snap && snap.__extra !== undefined) PAGE_EXTRAS[page].set(snap.__extra);
    }
    // blankStatTiles: the Alerts/Traps/Syslog totals come from the charts
    // load; when it is cancelled or fails they would name the previous range
    // under the new pills (the tiles carry no range label), so they show "--"
    // instead, and a basis line under the total (Syslog's) goes back to empty.
    // statTilesHours[page]: the range the tiles were last drawn for. Tiles
    // still showing the requested range (a refresh after an ack) stay.
    var statTilesHours = {};
    function blankStatTiles(page, hrs) {
        if (statTilesHours[page] === hrs) return;
        statTilesHours[page] = null;
        ['total', 'critical', 'warning', 'info'].forEach(function(k) {
            var el = document.getElementById(page + '-' + k);
            if (el) el.textContent = '--';
        });
        var basis = document.getElementById(page + '-total-basis');
        if (basis) basis.textContent = '';
    }

    function runFilterLoad(key, run, onOK, opts) {
        opts = opts || {};
        var page = opts.page || key;
        var loadKey = 'filter-' + key;
        var host = opts.noOverlay ? null : document.getElementById(opts.host || (key + '-load-host'));
        // The page handle is resolved when needed, not now: on a page's FIRST
        // load (attachAnalyticsPage's first commit) it has not been assigned
        // yet, and a Cancel/error must still be able to restore through it.
        function apNow() { return analyticsPages[page]; }
        var ap0 = apNow();
        // The query this load asks for: an explicit snapshot (paging continues
        // the SHOWN query), the state handed to onChange (the first load, when
        // there is no handle yet), or the handle's current state.
        var src = opts.snap || opts.state || ((ap0 && ap0.getState) ? ap0.getState() : null);
        var want = src ? Object.assign({}, src) : null;
        if (want && PAGE_EXTRAS[page] && want.__extra === undefined) want.__extra = PAGE_EXTRAS[page].get();
        if (opts.fromPoll) {
            if (AC.chartLoadBusy(loadKey)) return Promise.resolve();
            var gen = filterGen[key] = (filterGen[key] || 0) + 1;
            return Promise.resolve().then(function() { return run(undefined); }).then(function(data) {
                if (filterGen[key] !== gen || !data) return;
                // Only the page's TABLE load records the shown query: a charts
                // load's query is the controls', which may be a filter that is
                // still loading (or was dropped) rather than the rows' one.
                if (key !== page && data.data) chartsDrawn[key] = true;
                if (want && key === page) shownQuery[page] = want;
                // Fresh rows replace what a Cancel/error notice referred to.
                if (host) AC.chartNoticeClear(host);
                onOK(data);
            }).catch(function(e) { fwmonLog.error('Refresh of ' + key + ' failed:', e); });
        }
        filterGen[key] = (filterGen[key] || 0) + 1; // drops a poll already in flight
        // A Cancel puts the controls back to the shown query, so Retry must
        // first re-apply this one — retrying from the restored controls would
        // just reload the old results.
        // A charts load shares the page's controls with the table load; while a
        // newer table load runs, the controls are ITS query (see Cancel below).
        function siblingBusy() { return key !== page && AC.chartLoadBusy('filter-' + page, true); }
        var retryCancelled = opts.retry && function() {
            // A charts Retry while a newer table load runs would draw charts for
            // a query that may never be shown; that table's success reloads the
            // charts anyway.
            if (siblingBusy()) return;
            var ap = apNow(); if (want && ap && ap.restore && !siblingBusy()) restoreQuery(ap, page, want);
            opts.retry(opts.prev);
        };
        return AC.chartLoad(host, run, {
            key: loadKey,
            label: opts.label || 'Loading…',
            escScope: document.getElementById('page-' + page)
        }).then(function(r) {
            if (r.superseded) {
                // Stopped by leaving the page (nothing newer took over): what
                // this load would have replaced is now stale too.
                if (opts.onFail && !AC.chartLoadBusy(loadKey, true)) opts.onFail();
                return { superseded: true };
            }
            var hadResults = (key === page) ? !!shownQuery[page] : !!chartsDrawn[key];
            if (r.cancelled) {
                var back = shownQuery[page] || opts.prev;
                // A charts load shares the page's controls with the table load.
                // If a newer table load is still running, the controls belong
                // to IT — restoring them would put a query over rows it is not.
                if (opts.onFail) opts.onFail();
                var apC = apNow();
                if (back && apC && apC.restore && !siblingBusy()) restoreQuery(apC, page, back);
                AC.chartNotice(host, hadResults ? 'Cancelled — showing the previous results' : 'Cancelled', { dim: false, onRetry: retryCancelled });
                return;
            }
            if (r.error || !r.data) {
                if (r.error) fwmonLog.error('Loading ' + key + ' failed:', r.error);
                if (opts.onFail) opts.onFail();
                // Same as Cancel: the rows on screen are the shown query's, so
                // the controls go back to it — otherwise Prev/Next and Load
                // more would page a query whose first page never appeared.
                // Retry re-applies the failed query first.
                var shown = shownQuery[page] || opts.prev;
                // Not while the user has a newer edit PENDING in this page's
                // filters: a background failure must not wipe it (it commits
                // and loads when the debounce fires). Mere focus is not enough
                // — a search box keeps focus after its own debounced load.
                var apE = apNow();
                var typing = !!(apE && apE.hasPendingEdit && apE.hasPendingEdit());
                if (shown && apE && apE.restore && !siblingBusy() && !typing) restoreQuery(apE, page, shown);
                if (host) AC.chartNotice(host, hadResults ? 'Could not load results — showing the previous results' : 'Could not load results', { dim: false, onRetry: retryCancelled });
                else AC.showError('Could not load results'); // a quiet load has no host to annotate
                return;
            }
            if (key !== page && r.data.data) chartsDrawn[key] = true;
            if (want && key === page) shownQuery[page] = want;
            onOK(r.data);
        });
    }

    // Load keys (or key prefixes) owned by each page. Leaving a page stops its
    // loads silently (no Cancel notice, no restore rewriting the URL of the
    // page just opened).
    var PAGE_LOAD_KEYS = {
        syslog: ['filter-syslog'],
        alerts: ['filter-alerts'],
        traps: ['filter-traps'],
        audit: ['filter-audit'],
        'threat-intel': ['ti-'],
        flows: ['flows-'],
        events: ['events-'],
        reports: ['report-'],
        // No 'connections' entry: the map side panel stays open across a page
        // change, so its loads finish into it (its host is hidden, so Esc
        // cannot reach them) instead of leaving a blank chart nothing reloads.
        'event-rules': ['event-rules', 'ep-']
    };

    // Every navigation path calls this — loadPageData, and the analytics
    // pages' reseedFromURL shortcut (in-app links and browser back/forward),
    // which skips loadPageData. A load left running on a hidden page could
    // otherwise be cancelled later and rewrite the visible page's URL.
    function cancelOtherPageLoads(page) {
        Object.keys(PAGE_LOAD_KEYS).forEach(function(p) {
            if (p !== page) PAGE_LOAD_KEYS[p].forEach(function(k) { AC.chartLoadCancel(k); });
        });
    }

    function loadPageData(page) {
        cancelOtherPageLoads(page);
        // Close the NOC live stream when navigating away so the SSE connection
        // isn't left open in the background.
        if (page !== 'noc' && window.FwmonNOC && window.FwmonNOC.stop) {
            window.FwmonNOC.stop();
        }
        switch(page) {
            case 'dashboard': loadDashboard(); break;
            case 'devices': loadDevices(); break;
            case 'connections': loadConnections(); break;
            case 'syslog': wireSyslogAnalyticsPage(); loadSyslog(); break;
            case 'events':
                // The Events page is owned by FwmonEvents (admin-events.js), a
                // self-contained module like FwmonFlows: it binds its own
                // controls, syncs filters with the URL, and renders the table.
                if (window.FwmonEvents && window.FwmonEvents.init) {
                    window.FwmonEvents.init();
                } else {
                    console.error('admin-events.js failed to load — Events page unavailable');
                    AC.showError('Events module failed to load — try refreshing the page');
                }
                break;
            case 'flows':
                // v0.10.211: the Flows tab is owned by FwmonFlows (admin-flows.js).
                // It binds its own controls, syncs filters with the URL, and
                // handles uPlot rendering. Devices + probes lists are populated
                // for the filter dropdowns first so
                // FwmonFlows.applyStateToControls() can label any pre-applied
                // filter chips. There is no legacy fallback renderer anymore —
                // the pre-v0.10.211 loadFlows()/loadFlowCharts() path was
                // removed (LC-49): it targeted DOM ids that no longer exist and
                // rendered 8-column rows into the current 9-column table, so it
                // crashed instead of degrading. Surface the failure instead.
                ensureFlowFilterLists().then(function() {
                    if (window.FwmonFlows && window.FwmonFlows.init) {
                        window.FwmonFlows.init();
                    } else {
                        console.error('admin-flows.js failed to load — Flows page unavailable');
                        AC.showError('Flows module failed to load — try refreshing the page');
                    }
                });
                break;
            case 'noc': if (window.FwmonNOC && window.FwmonNOC.init) window.FwmonNOC.init(); break;
            case 'threat-intel': if (window.FwmonThreatIntel && window.FwmonThreatIntel.init) window.FwmonThreatIntel.init(); break;
            case 'settings':
                // v0.11.14: section nav / hash routing / dirty tracking. The
                // reload hook makes Discard = re-run loadSettings().
                if (window.FwmonSettingsUI) FwmonSettingsUI.init({ reload: loadSettings });
                loadSettings();
                break;
            case 'profile': if (window.FwmonProfile) FwmonProfile.initPage(); break;
            case 'reports': if (window.AdminReports && window.AdminReports.init) window.AdminReports.init(); break;
            case 'alerts': wireAlertsAnalyticsPage(); loadAlerts(); break;
            case 'traps': wireTrapsAnalyticsPage(); loadTraps(); break;
            case 'alerting': if (window.FwmonAlerting && window.FwmonAlerting.init) window.FwmonAlerting.init(); break;
            case 'ipsec': if (window.FwmonIPSec && window.FwmonIPSec.init) window.FwmonIPSec.init(); break;
            case 'alert-policies': loadAlertPolicies(); break;
            case 'event-rules': if (window.FwmonEventProfiles && window.FwmonEventProfiles.init) window.FwmonEventProfiles.init(); break;
            case 'probes': if (window.FwmonProbes && window.FwmonProbes.init) window.FwmonProbes.init(); break;
            case 'sites': if (window.FwmonSites && window.FwmonSites.init) window.FwmonSites.init(); break;
            case 'irc': if (window.FwmonIrc && window.FwmonIrc.init) window.FwmonIrc.init(); break;
            case 'maintenance': loadMaintenance(); break;
            case 'audit': wireAuditAnalyticsPage(); loadAuditLogs(); break;
        }
    }

    // ---- Dashboard ----
    // The dashboard is the customizable system-health console rendered by
    // FwmonDashboard (admin-dashboard-modules.js), fed by the background
    // /api/dashboard/health snapshot. The older stat-grid dashboard (stale and
    // noisy device cards, probe detail modal, activity charts) was unreachable
    // behind this delegation and was removed in v0.11.257.
    function loadDashboard() {
        if (window.FwmonDashboard) window.FwmonDashboard.load();
    }

    // "#38e1ff" / "#fff" -> "56, 225, 255" for building rgba() gradient stops.
    function hexToRgb(hex) {
        var h = String(hex).trim().replace('#', '');
        if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
        var n = parseInt(h, 16);
        if (h.length !== 6 || isNaN(n)) return '56, 225, 255'; // volt fallback
        return ((n >> 16) & 255) + ', ' + ((n >> 8) & 255) + ', ' + (n & 255);
    }

    function createChart(canvasId, type, labels, datasets, opts) {
        if (chartInstances[canvasId]) { chartInstances[canvasId].destroy(); }
        var canvas = document.getElementById(canvasId);
        if (!canvas) return;
        var ctx2d = canvas.getContext('2d');
        var isDoughnut = type === 'doughnut' || type === 'pie';

        // Enhance datasets with area gradients if it's a line chart.
        // The fill is derived from each line's own color (any hex) and is
        // punchier in the dark theme — flat near-black surfaces swallow a
        // faint fill, so dark gets a stronger, richer multi-stop ramp while
        // light stays tasteful. pointBorder uses the card surface token so
        // markers read on either theme.
        if (type === 'line' && ctx2d) {
            var ac = window.AdminCommon || {};
            var cardSurface = ac.cssVar ? ac.cssVar('--fwmon-card-bg', '#161b22') : '#161b22';
            datasets.forEach(function(ds) {
                var color = ds.borderColor || '#4c8dff';
                // Shared theme-aware fill (AdminCommon.fillGradient) so the Day/
                // Night recolor pass rebuilds the same ramp; fall back to a local
                // build if admin-common.js hasn't loaded yet.
                if (ac.fillGradient) {
                    ds.backgroundColor = ac.fillGradient(ctx2d, color, 250);
                } else {
                    var rgb = hexToRgb(color);
                    var gradient = ctx2d.createLinearGradient(0, 0, 0, 250);
                    gradient.addColorStop(0, 'rgba(' + rgb + ',0.46)');
                    gradient.addColorStop(0.55, 'rgba(' + rgb + ',0.16)');
                    gradient.addColorStop(1, 'rgba(' + rgb + ',0)');
                    ds.backgroundColor = gradient;
                }
                ds.fill = true;
                // User-specified marker format (v0.11.71, reverting the
                // v0.11.69 hollow experiment): SOLID dot in the line's own
                // color, with a CLEAR border — the border matches the card
                // surface, so it reads as a see-through gap cutting the line
                // around each point. Same scheme in both themes (the surface
                // token flips white/dark automatically). Do NOT swap these
                // two back into hollow rings.
                ds.pointBackgroundColor = color;
                ds.pointBorderColor = cardSurface;
                ds.pointBorderWidth = 2;
                ds.pointRadius = 4;
                ds.pointHoverRadius = 6;
                ds.tension = 0.4; // smooth curve
            });
        } else if (isDoughnut) {
            var ac = window.AdminCommon || {};
            var borderCol = ac.cssVar ? ac.cssVar('--fwmon-chart-arc-border', '#161b22') : '#161b22';
            datasets.forEach(function(ds) {
                ds.borderWidth = 3;
                ds.borderColor = borderCol;
                ds.hoverBorderWidth = 0;
            });
        }

        var defaults = {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                intersect: false,
                mode: 'index',
            },
            plugins: {
                legend: {
                    position: isDoughnut ? 'bottom' : 'top',
                }
            },
            scales: isDoughnut ? {} : {
                x: { ticks: { maxRotation: 0, maxTicksLimit: 8 } },
                y: { beginAtZero: true }
            }
        };
        
        var mergedOpts = Object.assign({}, defaults, opts || {});
        if (isDoughnut) {
            mergedOpts.cutout = '75%';
            // Chart.js copies each arc's borderColor/borderWidth onto its
            // legend marker, so the segment ring would also outline the
            // legend swatches. The ring belongs on the graph only — strip
            // it from the legend markers.
            mergedOpts.plugins = mergedOpts.plugins || {};
            mergedOpts.plugins.legend = mergedOpts.plugins.legend || { position: 'bottom' };
            mergedOpts.plugins.legend.labels = mergedOpts.plugins.legend.labels || {};
            mergedOpts.plugins.legend.labels.generateLabels = function(chart) {
                var ov = (Chart.overrides[chart.config.type] || Chart.overrides.doughnut);
                var items = ov.plugins.legend.labels.generateLabels(chart);
                items.forEach(function(item) { item.lineWidth = 0; });
                return items;
            };
        }

        chartInstances[canvasId] = new Chart(canvas, { type: type, data: { labels: labels, datasets: datasets }, options: mergedOpts });
    }

    // ---- Devices ----
    function loadDevices() {
        Promise.all([
            apiFetch(API_BASE + '/devices'),
            apiFetch(API_BASE + '/probes'),
            apiFetch(API_BASE + '/sites')
        ]).then(function(results) {
            var devResult = results[0];
            var probeResult = results[1];
            var siteResult = results[2];
            if (!devResult) return;
            currentDevices = devResult.data || [];
            currentProbes = probeResult && probeResult.data ? probeResult.data : [];
            currentSites = siteResult && siteResult.data ? siteResult.data : [];
            window.currentDevices = currentDevices;

            populateProbeSelect('device-probe');
            populateSiteSelect('device-site');

            renderDevices();
            // /purge-jobs is admin-only: fetch it only for an admin session so
            // an operator's Devices page never 403s in the background.
            AC.whenMe().then(function(me) {
                if (me && me.role === 'admin' && currentDevices.some(isRetiredDevice)) loadPurgeJobs();
            }).catch(function() { /* role unknown — badges stay off */ });
        }).catch(function(e) {
            fwmonLog.error('Failed to load devices:', e);
        });
    }

    // Devices page filter tab: 'active' (default) | 'retired' | 'all'. A retired
    // device (retired_at set) keeps every row of history and is hidden from the
    // default tab; the Retired tab is where it can be restored.
    var deviceFilter = 'active';

    function isRetiredDevice(d) { return !!(d && d.retired_at); }

    // Devices that still take part in polling, maps and counts. Retired devices
    // stay in currentDevices so name lookups (alerts, syslog, chips) keep working.
    function activeDevices() {
        return currentDevices.filter(function(d) { return !isRetiredDevice(d); });
    }

    function filterDevices(filter) {
        deviceFilter = filter || 'active';
        document.querySelectorAll('#page-devices .device-filter-tab').forEach(function(t) {
            t.classList.toggle('active', t.dataset.filter === deviceFilter);
        });
        renderDevices();
    }

    // Re-renders the Devices table from currentDevices without a refetch, so the
    // filter tabs are instant. loadDevices() fetches, then calls this.
    function renderDevices() {
        var tbody = document.querySelector('#devices-table tbody');
        if (!tbody) return;
        var rows = deviceFilter === 'all' ? currentDevices
            : currentDevices.filter(function(d) { return isRetiredDevice(d) === (deviceFilter === 'retired'); });
        var emptyText = deviceFilter === 'retired' ? 'No retired devices'
            : deviceFilter === 'active' && currentDevices.length ? 'No active devices — see the Retired tab'
            : 'No devices configured';
        tbody.innerHTML = rows.map(function(d) {
            var retired = isRetiredDevice(d);
            var retiredBadge = retired
                ? ' <span class="badge unknown" title="' + escapeHtml('Retired ' + formatDate(d.retired_at) + ' — data preserved') + '">RETIRED ' + escapeHtml(AC.formatDay(d.retired_at)) + '</span>'
                : '';
            // A retired device is no longer polled, so its stored status is
            // frozen at whatever it was at retire time: never paint the live
            // pulse-dot/status badge for it (a device retired while online
            // would stay green forever). The RETIRED badge next to the name
            // carries the state; the status cell shows a muted dash.
            var statusCell = retired
                ? '<span style="color:var(--fwmon-text-mute)" title="Not polled — retired">—</span>'
                : '<span class="pulse-dot ' + (d.status === 'online' ? 'online' : 'offline') + '"></span><span class="badge ' + escapeHtml(d.status) + '">' + escapeHtml(d.status).toUpperCase() + '</span>';
            var purgeSlot = retired ? '<span id="dev-purge-' + d.id + '">' + purgeBadgeHtml(purgeJobs[d.id]) + '</span>' : '';
            var actions = retired
                ? retiredActionsHtml(d, purgeJobs[d.id])
                : AC.sshLaunchButton(d, true) +
                  AC.iconButton({ action: 'device-alert-config', id: d.id, icon: 'bell', title: 'Alert settings', minRole: 'operator' }) +
                  AC.iconButton({ action: 'edit-device', id: d.id, icon: 'pencil', title: 'Edit device', minRole: 'operator' }) +
                  AC.iconButton({ action: 'retire-device', id: d.id, icon: 'archive', title: 'Retire device (keeps history)', danger: true, minRole: 'operator' });
            return '<tr' + (retired ? ' class="device-retired"' : '') + '>' +
                    '<td><a href="/admin/devices/' + d.id + '" style="color:var(--fwmon-accent);text-decoration:none;font-weight:600">' + escapeHtml(d.name) + '</a>' + retiredBadge + purgeSlot + (d.description ? '<br><span style="color:var(--fwmon-text-mute);font-size:0.78rem;">' + escapeHtml(d.description) + '</span>' : '') + '</td>' +
                    '<td class="mono">' + escapeHtml(d.ip_address) + '</td>' +
                    '<td>' + (d.probe ? escapeHtml(d.probe.name) : '<span style="color:var(--fwmon-text-mute)">-</span>') + '</td>' +
                    '<td>' + (d.site ? escapeHtml(d.site.name) : '<span style="color:var(--fwmon-text-mute)">-</span>') + '</td>' +
                    '<td id="dev-cpu-' + d.id + '" style="color:var(--fwmon-text-mute)">-</td>' +
                    '<td id="dev-mem-' + d.id + '" style="color:var(--fwmon-text-mute)">-</td>' +
                    '<td id="dev-sess-' + d.id + '" style="color:var(--fwmon-text-mute)">-</td>' +
                    '<td class="td-nowrap">' + statusCell + '</td>' +
                    '<td><input type="checkbox" ' + (d.public_visible ? 'checked ' : '') + (retired ? 'disabled ' : '') + 'data-action="toggle-public-visible" data-id="' + d.id + '"></td>' +
                    '<td><div class="row-actions" id="dev-actions-' + d.id + '">' + actions + '</div></td>' +
                '</tr>';
        }).join('') || '<tr><td colspan="10" class="empty-state">' + emptyText + '</td></tr>';

        loadDeviceEnrichments();
        loadDeviceAlertIndicators();
        syncPurgePolling();
    }

    // ---- Permanent purge of a retired device (v0.11.243) ----
    // The dialog itself (estimate, name confirm, password + 2FA, POST) is shared
    // with the device-detail page via AC.openPurgeDevice; this page owns the
    // per-row state: a PURGING badge with live counts while a job is active
    // (Restore hidden, Cancel shown), a FAILED/CANCELLED badge with the error in
    // the tooltip afterwards (Restore + Delete permanently back), and the row
    // disappearing once the job is done.

    function purgeBadgeHtml(job) {
        if (!job) return '';
        var progress = AC.purgeProgressText(job);
        if (AC.purgeJobActive(job)) {
            return ' <span class="badge critical" title="' + escapeHtml('Purge in progress — ' + progress) + '">PURGING · ' +
                escapeHtml(AC.formatNum(job.rows_deleted || 0)) + ' rows</span>';
        }
        if (job.status === 'failed') {
            return ' <span class="badge critical" title="' + escapeHtml('Purge failed after ' + progress + (job.error ? ': ' + job.error : '') + '. Delete permanently again to resume.') + '">PURGE FAILED</span>';
        }
        if (job.status === 'cancelled') {
            return ' <span class="badge unknown" title="' + escapeHtml('Purge cancelled after ' + progress + (job.error ? ': ' + job.error : '') + '. Rows already removed are gone; Delete permanently again to resume.') + '">PURGE CANCELLED</span>';
        }
        return '';
    }

    function retiredActionsHtml(d, job) {
        if (AC.purgeJobActive(job)) {
            return '<button class="btn sm secondary" data-action="purge-cancel" data-min-role="admin" data-id="' + d.id + '" title="' + escapeHtml('Stop the running purge — ' + AC.purgeProgressText(job)) + '">Cancel purge</button>';
        }
        return '<button class="btn sm" data-action="restore-device" data-min-role="operator" data-id="' + d.id + '" title="Restore this device and resume polling">Restore</button>' +
            AC.iconButton({ action: 'purge-device', id: d.id, icon: 'trash', title: 'Delete permanently', danger: true, minRole: 'admin' });
    }

    // Patches one retired row in place (badge slot + actions) so a 5s poll
    // never re-renders the whole table (which would refetch enrichments).
    function renderPurgeRow(d) {
        var job = purgeJobs[d.id];
        var slot = document.getElementById('dev-purge-' + d.id);
        var actions = document.getElementById('dev-actions-' + d.id);
        if (slot) slot.innerHTML = purgeBadgeHtml(job);
        if (actions) actions.innerHTML = retiredActionsHtml(d, job);
    }

    function loadPurgeJobs() {
        apiFetch(API_BASE + '/purge-jobs').then(function(resp) {
            var next = {};
            ((resp && resp.data) || []).forEach(function(j) {
                var cur = next[j.device_id];
                // Prefer the active job for a device; otherwise the newest one.
                if (!cur || (AC.purgeJobActive(j) && !AC.purgeJobActive(cur)) ||
                    (AC.purgeJobActive(j) === AC.purgeJobActive(cur) && j.id > cur.id)) {
                    next[j.device_id] = j;
                }
            });
            purgeJobs = next;
            // A finished job means the device row is gone server-side: reload
            // the list so it disappears (and say so once).
            var finished = currentDevices.filter(function(d) { return next[d.id] && next[d.id].status === 'done'; });
            if (finished.length) {
                finished.forEach(function(d) { AC.showSuccess('"' + d.name + '" permanently deleted'); });
                loadDevices();
                return;
            }
            currentDevices.forEach(function(d) { if (isRetiredDevice(d)) renderPurgeRow(d); });
            syncPurgePolling();
        }).catch(function(e) {
            fwmonLog.error('Failed to load purge jobs:', e);
        });
    }

    function startPurgePolling() {
        if (purgeJobsTimer) return;
        purgeJobsTimer = AC.pollWhenVisible(loadPurgeJobs, 5000, { immediate: false });
    }

    function stopPurgePolling() {
        if (purgeJobsTimer) {
            if (typeof purgeJobsTimer.stop === 'function') purgeJobsTimer.stop();
            purgeJobsTimer = null;
        }
    }

    // Poll only while a job is in flight for a listed device.
    function syncPurgePolling() {
        var active = currentDevices.some(function(d) { return AC.purgeJobActive(purgeJobs[d.id]); });
        if (active) startPurgePolling(); else stopPurgePolling();
    }

    function openPurgeDeviceRow(id) {
        var d = currentDevices.find(function(x) { return x.id === id; });
        if (!d) return;
        AC.openPurgeDevice(id, d.name, {
            onQueued: function(job) {
                if (job && job.device_id === id) purgeJobs[id] = job;
                renderPurgeRow(d);
                syncPurgePolling();
                loadPurgeJobs();
            }
        });
    }

    function cancelPurgeRow(id) {
        AC.cancelPurgeDevice(id).then(function(ok) {
            if (ok) loadPurgeJobs();
        }).catch(function(e) {
            fwmonLog.error('Error cancelling purge:', e);
            AC.showError('Error cancelling purge: ' + e.message);
        });
    }

    function loadDeviceAlertIndicators() {
        // Retired rows carry no alert-config indicator (nothing fires for them).
        activeDevices().forEach(function(d) {
            apiFetch(API_BASE + '/devices/' + d.id + '/alert-config').then(function(resp) {
                if (!resp || !resp.data || !resp.data.id) return;
                var cfg = resp.data;
                var nameCell = document.querySelector('#devices-table a[href="/admin/devices/' + d.id + '"]');
                if (!nameCell) return;
                // Remove existing indicators
                var existing = nameCell.parentNode.querySelector('.device-alert-indicator');
                if (existing) existing.remove();
                var indicator = document.createElement('span');
                indicator.className = 'device-alert-indicator';
                if (!cfg.alerts_enabled) {
                    indicator.className += ' muted';
                    indicator.title = 'Alerts disabled';
                } else {
                    indicator.className += ' custom';
                    indicator.title = 'Custom alert config';
                }
                nameCell.parentNode.insertBefore(indicator, nameCell.nextSibling);
            }).catch(function(err) {
                console.error('Failed to load device alert indicators:', err);
            });
        });
    }

    function loadDeviceEnrichments() {
        apiFetch(API_BASE + '/dashboard').then(function(r) {
            if (!r || !r.data || !r.data.enrichments) return;
            var enrichments = r.data.enrichments;
            Object.keys(enrichments).forEach(function(id) {
                var e = enrichments[id];
                var cpuEl = document.getElementById('dev-cpu-' + id);
                var memEl = document.getElementById('dev-mem-' + id);
                var sessEl = document.getElementById('dev-sess-' + id);
                var rows = e.status_rows || 0;
                if (!e.has_status) {
                    if (cpuEl) { cpuEl.textContent = 'No data'; cpuEl.title = '0 system_status records (device_id=' + id + '). Check collector logs.'; }
                    if (memEl) { memEl.textContent = 'No data'; memEl.title = '0 system_status records (device_id=' + id + ').'; }
                    if (sessEl) { sessEl.textContent = 'No data'; sessEl.title = '0 system_status records (device_id=' + id + ').'; }
                    return;
                }
                var polledInfo = e.status_time ? 'Last: ' + formatDate(e.status_time) + ' | ' + rows + ' records' : rows + ' records';
                if (cpuEl) {
                    cpuEl.textContent = e.cpu_usage.toFixed(1) + '%';
                    cpuEl.style.color = e.cpu_usage >= 80 ? '#f85149' : (e.cpu_usage >= 60 ? '#d29922' : '#3fb950');
                    cpuEl.title = polledInfo;
                }
                if (memEl) {
                    memEl.textContent = e.memory_usage.toFixed(1) + '%';
                    memEl.style.color = e.memory_usage >= 80 ? '#f85149' : (e.memory_usage >= 60 ? '#d29922' : '#3fb950');
                    memEl.title = polledInfo;
                }
                if (sessEl) {
                    sessEl.textContent = e.session_count.toLocaleString();
                    sessEl.style.color = '#c9d1d9';
                    sessEl.title = polledInfo;
                }
            });
        }).catch(function(err) {
            console.error('Failed to load device enrichments:', err);
        });
    }

    function formatBucketTime(bucket, hours) {
        if (!bucket) return '';
        // Bucket labels are UTC with no designator; `new Date(bucket)` read them
        // as LOCAL time, so the point was placed at the wrong instant before
        // being formatted into the display timezone.
        var d = (AC && AC.parseUtcBucket) ? AC.parseUtcBucket(bucket) : new Date(bucket);
        if (!d || isNaN(d.getTime())) return bucket.substring(11,16) || bucket;
        var tz = AC.getTimezone();
        if (!hours || hours <= 24) {
            return d.toLocaleString('en-US', { timeZone: tz, hour: '2-digit', minute: '2-digit', hour12: false });
        } else if (hours <= 168) {
            return d.toLocaleString('en-US', { timeZone: tz, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
        } else {
            return d.toLocaleString('en-US', { timeZone: tz, month: '2-digit', day: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
        }
    }

    function populateProbeSelect(selectId) {
        var sel = document.getElementById(selectId);
        if (!sel) return;
        var current = sel.value;
        sel.innerHTML = '<option value="">None</option>' + currentProbes.map(function(p) {
            return '<option value="' + p.id + '">' + escapeHtml(p.name) + (p.site ? ' (' + escapeHtml(p.site.name) + ')' : '') + '</option>';
        }).join('');
        sel.value = current;
    }

    function populateSiteSelect(selectId) {
        var sel = document.getElementById(selectId);
        if (!sel) return;
        var current = sel.value;
        sel.innerHTML = '<option value="">None</option>' + currentSites.map(function(s) {
            return '<option value="' + s.id + '">' + escapeHtml(s.name) + (s.region ? ' - ' + escapeHtml(s.region) : '') + '</option>';
        }).join('');
        sel.value = current;
    }

    // ---- Connections ----
    // Single row renderer shared by loadConnections and the status poller's
    // re-render (they had drifted: the poller's copy lost the Edit button
    // and the device-detail links). Icon actions + nowrap device cells so
    // rows stay on one line.
    function renderConnectionRow(c) {
        var srcName = c.source_device ? c.source_device.name : ('DEV-' + c.source_device_id);
        var dstName = c.dest_device   ? c.dest_device.name   : ('DEV-' + c.dest_device_id);
        var actions = '<div class="row-actions">' +
            AC.iconButton({ href: '/admin/connections/' + c.id, icon: 'eye', title: 'Connection details' }) +
            AC.iconButton({ action: 'edit-connection', id: c.id, icon: 'pencil', title: 'Edit connection', minRole: 'operator' }) +
            (c.auto_detected
                ? '<span class="icon-btn static" title="Auto-managed — created and removed by connection detection" aria-label="Auto-managed connection">' + AC.icon('shield') + '</span>'
                : AC.iconButton({ action: 'delete-connection', id: c.id, icon: 'trash', title: 'Delete connection', danger: true, minRole: 'operator' })) +
            '</div>';
        return '<tr>' +
            '<td class="td-ellipsis" title="' + escapeHtml(c.name) + '">' + escapeHtml(c.name) + (c.auto_detected ? ' <span class="badge" style="background:#388bfd;color:#fff;font-size:0.65rem;padding:1px 5px;">AUTO</span>' : '') + '</td>' +
            '<td class="td-ellipsis" title="' + escapeHtml(srcName) + '">' + AC.deviceLink(c.source_device_id, srcName) + '</td>' +
            '<td class="td-ellipsis" title="' + escapeHtml(dstName) + '">' + AC.deviceLink(c.dest_device_id, dstName) + '</td>' +
            '<td class="td-nowrap">' + escapeHtml(c.connection_type ? c.connection_type.toUpperCase() : 'IPSEC') + '</td>' +
            '<td class="td-nowrap"><span class="badge ' + escapeHtml(c.status) + '">' + escapeHtml(c.status).toUpperCase() + '</span></td>' +
            '<td>' + matchMethodBadge(c.match_method, c.auto_detected) + '</td>' +
            '<td style="font-size:0.8rem;color:var(--fwmon-text-faint);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + escapeHtml(c.tunnel_names || '') + '">' + escapeHtml(c.tunnel_names || '-') + '</td>' +
            '<td>' + actions + '</td>' +
        '</tr>';
    }

    function loadConnections() {
        Promise.all([
            apiFetch(API_BASE + '/devices'),
            apiFetch(API_BASE + '/connections'),
            apiFetch(API_BASE + '/connections/vpn-map').catch(function() { return {data: {}}; }),
            apiFetch(API_BASE + '/sites').catch(function() { return {data: []}; })
        ]).then(function(results) {
            var devicesResult = results[0];
            var connsResult = results[1];
            var vpnMapResult = results[2];
            var sitesResult = results[3];
            if (!devicesResult || !connsResult) return;
            currentDevices = devicesResult.data || [];
            currentConnections = connsResult.data || [];
            currentVpnMap = vpnMapResult && vpnMapResult.data ? vpnMapResult.data : {};
            currentSites = sitesResult && sitesResult.data ? sitesResult.data : [];
            window.currentConnections = currentConnections;
            window.currentDevices = currentDevices;
            deviceSiteMap = {};
            currentDevices.forEach(function(d) { deviceSiteMap[d.id] = d.site_id || null; });

            var tbody = document.querySelector('#connections-table tbody');
            tbody.innerHTML = currentConnections.map(renderConnectionRow).join('') ||
                '<tr><td colspan="8" class="empty-state">No connections configured</td></tr>';

            drawConnectionDiagram();
            populateDeviceSelects();
            startConnRefresh();
        }).catch(function(e) {
            console.error('Failed to load connections:', e);
        });
    }

    function startConnRefresh() {
        stopConnRefresh();
        // Visibility-gated (v0.10.214, bundle C2). The previous setInterval
        // hit the status-summary endpoint every 15s even when the admin
        // tab was hidden — meaningless work in a background tab.
        connRefreshTimer = AC.pollWhenVisible(pollConnectionStatuses, 15000, { immediate: false });
    }

    function stopConnRefresh() {
        if (connRefreshTimer) {
            if (typeof connRefreshTimer.stop === 'function') connRefreshTimer.stop();
            else clearInterval(connRefreshTimer);
            connRefreshTimer = null;
        }
    }

    function pollConnectionStatuses() {
        apiFetch(API_BASE + '/connections/status-summary').then(function(res) {
            if (!res || !res.data) return;
            var data = res.data;

            // Diff connection statuses
            var connChanges = [];
            var connMap = {};
            (data.connections || []).forEach(function(c) { connMap[c.id] = c.status; });
            currentConnections.forEach(function(c) {
                var newStatus = connMap[c.id];
                if (newStatus && newStatus !== c.status) {
                    connChanges.push({ id: c.id, status: newStatus, oldStatus: c.status });
                    c.status = newStatus; // update in-memory
                }
            });

            // Diff device statuses + collect per-device open-alert severity.
            var deviceChanges = [];
            var devMap = {};
            var alertSev = {};
            (data.devices || []).forEach(function(d) {
                devMap[d.id] = d.status;
                if (d.alert_severity) alertSev[d.id] = d.alert_severity;
            });
            currentDevices.forEach(function(d) {
                var newStatus = devMap[d.id];
                if (newStatus && newStatus !== d.status) {
                    deviceChanges.push({ id: d.id, status: newStatus, oldStatus: d.status });
                    d.status = newStatus;
                }
                // Keep the in-memory device's alert severity current so a later
                // diagram re-render (buildElements) paints the right colour.
                d.alert_severity = alertSev[d.id] || '';
            });

            // FWDiagram may not be loaded yet — diagram is lazy-loaded
            // (v0.10.214, bundle C3). Status updates only run if the
            // operator has actually opened the Connections tab.
            if (window.FWDiagram) {
                if (connChanges.length > 0 || deviceChanges.length > 0) {
                    FWDiagram.updateStatuses(connChanges, deviceChanges);
                }
                // Alert-severity overlay must refresh even when NO status changed
                // (e.g. an alert is acked/resolved while the device stays online),
                // else a cleared alert would keep pulsing. Cheap: it just diffs
                // node data attrs and (re)starts/stops pulse loops.
                if (FWDiagram.applyAlertSeverities) FWDiagram.applyAlertSeverities(alertSev);
            }

            // Refresh VPN badges on device nodes
            apiFetch(API_BASE + '/connections/vpn-map').then(function(vpnRes) {
                if (vpnRes && vpnRes.data) {
                    currentVpnMap = vpnRes.data;
                    if (window.FWDiagram) FWDiagram.updateVPNBadges(currentVpnMap);
                }
            }).catch(function(err) {
                console.error('Failed to refresh VPN badges:', err);
            });

            if (connChanges.length > 0) {
                // Re-render table for simplicity (same renderer as loadConnections).
                var tbody = document.querySelector('#connections-table tbody');
                if (tbody) {
                    tbody.innerHTML = currentConnections.map(renderConnectionRow).join('') ||
                        '<tr><td colspan="8" class="empty-state">No connections configured</td></tr>';
                }
            }
        }).catch(function(err) {
            console.error('Failed to poll connection statuses:', err);
        });
    }

    // ---- Syslog ----
    // opts: {prev} from the filter controls (restored on Cancel), {fromPoll}
    // from auto-refresh.
    function loadSyslog(opts) {
        opts = opts || {};
        return runFilterLoad('syslog', function(signal) {
            var p = Promise.resolve();
            if (currentProbes.length === 0) {
                p = apiFetch(API_BASE + '/probes', { signal: signal }).then(function(pr) { currentProbes = pr && pr.data ? pr.data : []; });
            }
            return p.then(function() {
                if (currentDevices.length === 0) {
                    return apiFetch(API_BASE + '/devices', { signal: signal }).then(function(dr) { currentDevices = dr && dr.data ? dr.data : []; });
                }
            }).then(function() {
                populateFilterProbes('syslog-filter-probe');
                populateFilterDevices('syslog-filter-device');
                // From the query STATE (the same snapshot runFilterLoad records
                // as shown), not the dropdowns: a deep-linked device/probe may
                // not be an <option> yet, and a half-typed search box is not
                // the committed query.
                return apiFetch(API_BASE + '/syslog?' + buildSyslogParams(10, firstPageQuery('syslog', opts)), { signal: signal });
            });
        }, function(result) {
            var messages = (result.data && result.data.messages) ? result.data.messages : [];
            var total = (result.data && result.data.total) ? result.data.total : 0;
            renderSyslogTable(messages, false);
            syslogOffset = messages.length;
            updateSyslogPagination(messages.length, total, !!(result.data && result.data.total_capped));
            loadSyslogCharts({ fromPoll: opts.fromPoll });
        }, { prev: opts.prev, state: opts.state, fromPoll: opts.fromPoll, label: 'Searching…', retry: function(p) { loadSyslog({ prev: p }); } });
    }

    var syslogTotalCount = 0;

    // total is capped server-side (total_capped): past 10,000 matching rows the
    // exact count cost seconds, so the pager reads "10,000+" and Next stays
    // enabled for as long as full pages keep coming back.
    function updateSyslogPagination(count, total, capped) {
        syslogTotalCount = total;
        var container = document.getElementById('syslog-pagination');
        if (!container) return;
        if (total === 0) {
            container.innerHTML = '';
            return;
        }
        var more = capped ? '+' : '';
        var from = syslogOffset - count + 1;
        var to = syslogOffset;
        var totalPages = Math.ceil(total / 10);
        var currentPage = Math.ceil(syslogOffset / 10);
        var atEnd = capped ? count < 10 : syslogOffset >= total;
        container.innerHTML =
            '<span style="color:var(--fwmon-text-faint);">Showing ' + from + '-' + to + ' of ' + total.toLocaleString() + more + ' stored, matching filters &nbsp;|&nbsp; </span>' +
            '<button class="btn secondary sm" data-action="prev-syslog"' + (currentPage <= 1 ? ' disabled' : '') + '>Prev</button> ' +
            '<span style="color:var(--fwmon-text-faint);">Page ' + currentPage + ' of ' + totalPages.toLocaleString() + more + ' &nbsp;</span>' +
            '<button class="btn secondary sm" data-action="next-syslog"' + (atEnd ? ' disabled' : '') + '>Next</button>';
    }

    // The page offsets change only when a page arrives: a cancelled Prev or
    // Next leaves the pager on the page still shown.
    function syslogPage(target) {
        // Paging continues the rows on screen: their query (shownQuery), not
        // the controls; and it waits for a running filter load instead of
        // silently superseding it.
        if (AC.chartLoadBusy('filter-syslog', true)) return;
        var snap = shownQuery.syslog;
        runFilterLoad('syslog', function(signal) {
            return apiFetch(API_BASE + '/syslog?' + buildSyslogParams(10, snap) + '&offset=' + target, { signal: signal });
        }, function(result) {
            var messages = (result.data && result.data.messages) ? result.data.messages : [];
            var total = (result.data && result.data.total) ? result.data.total : 0;
            if (messages.length === 0) return;
            renderSyslogTable(messages, false);
            syslogOffset = target + messages.length;
            updateSyslogPagination(messages.length, total, !!(result.data && result.data.total_capped));
        }, { snap: snap, retry: function() { syslogPage(target); } });
    }

    function prevSyslog() {
        if (syslogOffset <= 10) return;
        syslogPage(Math.max(0, syslogOffset - 20));
    }

    function nextSyslog() {
        syslogPage(syslogOffset);
    }

    function analyticsRangeLabel(hrs) {
        return (hrs >= 24 && hrs % 24 === 0) ? (hrs / 24) + 'd' : hrs + 'h';
    }

    // The two sources count different things, so the card says which one it is,
    // driven by the payload rather than by the selected pill: window_from is set
    // only when the server answered from the ingest meter (messages RECEIVED,
    // whole UTC hours); without it the figures are stored rows over exactly N
    // hours — the same definition as the pager below.
    function syslogStatsBasis(d, hrs) {
        if (!d.window_from) return 'Stored, last ' + analyticsRangeLabel(hrs);
        var from = new Date((d.partial && d.coverage_from) ? d.coverage_from : d.window_from);
        if (isNaN(from.getTime())) return 'Received, whole hours';
        var when = from.toLocaleString('en-US', { timeZone: AC.getTimezone(), month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
        return (d.partial ? 'Received since ' + when + ' (earliest counts held)' : 'Received since ' + when) + ', whole hours';
    }

    function loadSyslogCharts(opts) {
        opts = opts || {};
        var s = analyticsPages.syslog && analyticsPages.syslog.getState();
        var hoursParam = (s && s.hours) ? ('?hours=' + s.hours) : '';
        var hrs = (s && s.hours) ? Number(s.hours) : 24;
        runFilterLoad('syslog-charts', function(signal) {
            return apiFetch(API_BASE + '/syslog/stats' + hoursParam, { signal: signal });
        }, function(result) {
            if (!result.data) return;
            var d = result.data;
            document.getElementById('syslog-total').textContent = (d.total || 0).toLocaleString();
            var basis = document.getElementById('syslog-total-basis');
            if (basis) basis.textContent = syslogStatsBasis(d, hrs);
            var trendTitle = document.getElementById('syslog-trend-title');
            if (trendTitle) trendTitle.textContent = 'Message Trend (' + analyticsRangeLabel(hrs) + ')';
            var crit = 0, warn = 0, info = 0;
            (d.by_severity || []).forEach(function(s) {
                if (['Emergency','Alert','Critical'].indexOf(s.key) !== -1) crit += s.count;
                else if (['Error','Warning'].indexOf(s.key) !== -1) warn += s.count;
                else info += s.count;
            });
            document.getElementById('syslog-critical').textContent = crit.toLocaleString();
            document.getElementById('syslog-warning').textContent = warn.toLocaleString();
            document.getElementById('syslog-info').textContent = info.toLocaleString();
            statTilesHours.syslog = hrs;

            var labels = (d.over_time || []).map(function(b) { return formatBucketTime(b.bucket, hrs); });
            var counts = (d.over_time || []).map(function(b) { return b.count; });
            createChart('syslog-trend-chart','bar',labels,[{label:'Messages',data:counts,backgroundColor:'#58a6ff',borderRadius:3}]);

            var sevLabels = (d.by_severity || []).map(function(s) { return s.key; });
            var sevCounts = (d.by_severity || []).map(function(s) { return s.count; });
            var sevColors = sevLabels.map(function(l) {
                if (['Emergency','Alert'].indexOf(l) !== -1) return '#ff7b72';
                if (l === 'Critical') return '#f85149';
                if (l === 'Error') return '#da3633';
                if (l === 'Warning') return '#d2992a';
                if (l === 'Notice') return '#58a6ff';
                if (l === 'Info') return '#388bfd';
                return '#8b949e';
            });
            createChart('syslog-severity-chart','doughnut',sevLabels,[{data:sevCounts,backgroundColor:sevColors,borderWidth:0}]);
        }, { page: 'syslog', host: 'syslog-charts-host', fromPoll: opts.fromPoll, retry: function() { loadSyslogCharts(); }, onFail: function() { blankStatTiles('syslog', hrs); } });
    }

    // snap (optional): a query snapshot — paging continues the SHOWN query
    // (shownQuery.syslog), never a filter still loading or failed to load.
    function buildSyslogParams(limit, snap) {
        var parts = ['limit=' + limit];
        if (snap) {
            if (snap.hours && Number(snap.hours) !== 24) parts.push('hours=' + snap.hours);
            if (snap.probe_id) parts.push('probe_id=' + encodeURIComponent(snap.probe_id));
            if (snap.device_id) parts.push('device_id=' + encodeURIComponent(snap.device_id));
            if (snap.severity !== undefined && snap.severity !== '') parts.push('severity=' + encodeURIComponent(snap.severity));
            if (snap.search) parts.push('search=' + encodeURIComponent(snap.search));
            return parts.join('&');
        }
        var s = analyticsPages.syslog && analyticsPages.syslog.getState();
        var probe = document.getElementById('syslog-filter-probe');
        var device = document.getElementById('syslog-filter-device');
        var severity = document.getElementById('syslog-filter-severity');
        var search = document.getElementById('syslog-filter-search');
        if (s && s.hours && Number(s.hours) !== 24) parts.push('hours=' + s.hours);
        if (probe && probe.value) parts.push('probe_id=' + probe.value);
        if (device && device.value) parts.push('device_id=' + device.value);
        if (severity && severity.value !== '') parts.push('severity=' + severity.value);
        if (search && search.value) parts.push('search=' + encodeURIComponent(search.value));
        return parts.join('&');
    }

    function renderSyslogTable(messages, append) {
        var tbody = document.querySelector('#syslog-table tbody');
        var html = messages.map(function(m) {
            var typeBadge = '';
            if (m.message) {
                var typeMatch = m.message.match(/type=(\w+)/);
                var subMatch = m.message.match(/subtype=(\w+)/);
                if (typeMatch) {
                    var t = typeMatch[1];
                    typeBadge = '<span class="badge ' + (t === 'TRAFFIC' ? 'info' : (t === 'IPS' ? 'error' : (t === 'AV' ? 'critical' : 'warning'))) + '">' + t + '</span>';
                }
            }
            // Cross-page nav (v0.10.215, bundle E2): source IP filters the
            // syslog page to "all entries from this device"; hostname does
            // the same via its column. Both stay on the same page (no full
            // reload — admin SPA picks up the ?search param on load).
            var srcIpCell = m.source_ip
                ? AC.filterLink('syslog', { search: m.source_ip }, m.source_ip,
                    { title: 'Show all syslog entries from ' + m.source_ip })
                : '';
            var hostnameCell = m.hostname
                ? AC.filterLink('syslog', { search: m.hostname }, m.hostname,
                    { title: 'Show all syslog entries from ' + m.hostname })
                : '';
            return '<tr class="syslog-row" data-id="' + m.id + '">' +
                '<td style="white-space:nowrap;">' + formatDate(m.timestamp) + '</td>' +
                '<td class="mono">' + srcIpCell + '</td>' +
                '<td>' + hostnameCell + '</td>' +
                '<td><span class="badge ' + severityBadgeClass(m.severity) + '">' + (SEVERITY_NAMES[m.severity] || m.severity) + '</span></td>' +
                '<td>' + typeBadge + '</td>' +
                '<td class="expandable-msg">' + escapeHtml(m.message) + '</td>' +
            '</tr>';
        }).join('');
        if (append) tbody.innerHTML += html;
        else tbody.innerHTML = html || '<tr><td colspan="6" class="empty-state">No syslog messages</td></tr>';
    }

    function showSyslogDetail(id) {
        apiFetch(API_BASE + '/syslog/' + id).then(function(result) {
            if (!result || !result.data) return;
            var m = result.data;
            var body = document.getElementById('syslog-detail-body');
            var parsedHtml = '';
            if (typeof window.formatFortiGateLogHtml === 'function' && m.message) {
                parsedHtml = window.formatFortiGateLogHtml(m.message);
            } else {
                parsedHtml =
                    '<div style="margin-bottom:16px;">' +
                        '<div style="margin-bottom:8px;"><span style="color:var(--fwmon-text-faint);">Time:</span> ' + formatDate(m.timestamp) + '</div>' +
                        '<div style="margin-bottom:8px;"><span style="color:var(--fwmon-text-faint);">Severity:</span> <span class="badge ' + severityBadgeClass(m.severity) + '">' + (SEVERITY_NAMES[m.severity] || m.severity) + '</span></div>' +
                        '<div style="margin-bottom:8px;"><span style="color:var(--fwmon-text-faint);">Source IP:</span> <span style="font-family:monospace;color:var(--fwmon-accent);">' + escapeHtml(m.source_ip) + '</span></div>' +
                        '<div style="margin-bottom:8px;"><span style="color:var(--fwmon-text-faint);">Hostname:</span> ' + escapeHtml(m.hostname) + '</div>' +
                        '<div style="margin-bottom:8px;"><span style="color:var(--fwmon-text-faint);">App Name:</span> ' + escapeHtml(m.app_name) + '</div>' +
                    '</div>' +
                    '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;font-family:monospace;font-size:0.85rem;white-space:pre-wrap;word-break:break-all;">' + escapeHtml(m.message) + '</div>';
            }
            body.innerHTML = parsedHtml;
            AC.openModal('syslog-detail-modal');
        }).catch(function(err) {
            console.error('Failed to load syslog detail:', err);
            AC.showError('Failed to load syslog detail');
        });
    }
    function closeSyslogDetail() { AC.closeModal('syslog-detail-modal'); }

    // ---- Audit Logs ----
    var auditOffset = 0;
    var auditTotalCount = 0;
    var currentAuditLogs = [];

    function wireAuditAnalyticsPage() {
        if (!window.FwmonControls) return;
        if (analyticsPages.audit) {
            analyticsPages.audit.refresh();
            return;
        }
        analyticsPages.audit = FwmonControls.attachAnalyticsPage({
            page: 'audit',
            rangePillsId: 'audit-range-pills',
            chipsId: 'audit-active-chips',
            defaults: { hours: 24, actor: '', action: '' },
            inputs: [
                { id: 'audit-filter-actor',  stateKey: 'actor',  chipKey: 'actor' },
                { id: 'audit-filter-action', stateKey: 'action', chipKey: 'action' }
            ],
            selects: [],
            onChange: function(state, prev) { loadAuditLogs({ prev: prev, state: state }); }
        });
    }

    function loadAuditLogs(opts) {
        opts = opts || {};
        auditPage(0, opts.prev, opts.state);
    }

    // The offset changes only when a page arrives (see runFilterLoad). A
    // first-page load runs the controls' query; Prev/Next (paging) continue
    // the SHOWN query and wait for a running filter load.
    function auditPage(target, prev, st, paging) {
        if (paging && AC.chartLoadBusy('filter-audit', true)) return;
        var snap = paging ? shownQuery.audit : firstPageQuery('audit', { state: st });
        runFilterLoad('audit', function(signal) {
            return apiFetch(API_BASE + '/audit?' + buildAuditParams(10, snap) + (target ? '&offset=' + target : ''), { signal: signal });
        }, function(result) {
            var logs = (result.data && result.data.audit_logs) ? result.data.audit_logs : [];
            var total = (result.data && result.data.total) ? result.data.total : 0;
            if (target > 0 && logs.length === 0) return;
            currentAuditLogs = logs;
            renderAuditTable(logs, false);
            auditOffset = target + logs.length;
            updateAuditPagination(logs.length, total);
        }, { prev: prev, state: st, snap: snap, label: 'Searching…', retry: function(p) { auditPage(target, p, undefined, paging); } });
    }

    function buildAuditParams(limit, snap) {
        var parts = ['limit=' + limit];
        if (snap) {
            if (snap.hours && Number(snap.hours) !== 24) parts.push('hours=' + snap.hours);
            if (snap.actor) parts.push('actor=' + encodeURIComponent(String(snap.actor).trim()));
            if (snap.action) parts.push('action=' + encodeURIComponent(String(snap.action).trim()));
            return parts.join('&');
        }
        var s = analyticsPages.audit && analyticsPages.audit.getState();
        var actor = document.getElementById('audit-filter-actor');
        var action = document.getElementById('audit-filter-action');
        if (s && s.hours && Number(s.hours) !== 24) parts.push('hours=' + s.hours);
        if (actor && actor.value) parts.push('actor=' + encodeURIComponent(actor.value.trim()));
        if (action && action.value) parts.push('action=' + encodeURIComponent(action.value.trim()));
        return parts.join('&');
    }

    function renderAuditTable(logs, append) {
        var tbody = document.querySelector('#audit-table tbody');
        if (!tbody) return;
        
        var html = logs.map(function(log) {
            var statusClass = 'unknown';
            if (log.status >= 200 && log.status < 300) {
                statusClass = 'online';
            } else if (log.status >= 400) {
                statusClass = 'offline';
            }
            
            return '<tr class="audit-row" data-id="' + log.id + '">' +
                '<td>' + formatDate(log.created_at) + '</td>' +
                '<td><span style="font-weight:600;color:var(--fwmon-text);">' + escapeHtml(log.actor) + '</span></td>' +
                '<td><span class="badge ' + (log.method === 'DELETE' ? 'error' : (log.method === 'POST' ? 'success' : 'info')) + '">' + escapeHtml(log.method) + '</span></td>' +
                '<td style="font-family:monospace;color:var(--fwmon-text-faint);font-size:0.82rem;">' + escapeHtml(log.action) + '</td>' +
                '<td style="font-family:monospace;font-size:0.82rem;">' + escapeHtml(log.target || '—') + '</td>' +
                '<td><span class="badge ' + statusClass + '">' + log.status + '</span></td>' +
                '<td>' + escapeHtml(log.ip_address) + '</td>' +
                '</tr>';
        }).join('');
        
        if (append) {
            tbody.innerHTML += html;
        } else {
            tbody.innerHTML = html || '<tr><td colspan="7" style="text-align:center;color:var(--fwmon-text-faint);padding:24px;">No audit records found</td></tr>';
        }
        
        tbody.querySelectorAll('.audit-row').forEach(function(row) {
            row.addEventListener('click', function() {
                var id = row.getAttribute('data-id');
                showAuditDetail(id);
            });
            row.style.cursor = 'pointer';
        });
    }

    function updateAuditPagination(count, total) {
        auditTotalCount = total;
        var info = document.getElementById('audit-page-info');
        var prevBtn = document.getElementById('audit-prev');
        var nextBtn = document.getElementById('audit-next');
        if (!info || !prevBtn || !nextBtn) return;
        
        if (total === 0) {
            info.textContent = 'No records';
            prevBtn.disabled = true;
            nextBtn.disabled = true;
            return;
        }
        
        var from = auditOffset - count + 1;
        var to = auditOffset;
        var totalPages = Math.ceil(total / 10);
        var currentPage = Math.ceil(auditOffset / 10);
        
        info.innerHTML = 'Showing ' + from + '-' + to + ' of ' + total.toLocaleString();
        prevBtn.disabled = (currentPage <= 1);
        nextBtn.disabled = (auditOffset >= total);
    }

    function prevAudit() {
        if (auditOffset <= 10) return;
        auditPage(Math.max(0, auditOffset - 20), undefined, undefined, true);
    }

    function nextAudit() {
        auditPage(auditOffset, undefined, undefined, true);
    }

    function showAuditDetail(id) {
        var log = currentAuditLogs.find(function(l) { return String(l.id) === String(id); });
        if (!log) return;
        
        var body = document.getElementById('audit-detail-body');
        if (!body) return;
        
        var parsedHtml = 
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">Timestamp</span>' + formatDate(log.created_at) + '</div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">Actor</span>' + escapeHtml(log.actor) + ' (ID: ' + log.actor_id + ')</div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">Action Route</span><span style="font-family:monospace;font-size:0.85rem;color:var(--fwmon-accent);">' + escapeHtml(log.method) + ' ' + escapeHtml(log.action) + '</span></div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">Target Parameters</span><div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:8px;font-family:monospace;font-size:0.85rem;white-space:pre-wrap;word-break:break-all;">' + (log.target ? escapeHtml(log.target) : 'None') + '</div></div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">Status</span><span class="badge ' + (log.status >= 200 && log.status < 300 ? 'online' : 'offline') + '">' + log.status + '</span></div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">IP Address</span>' + escapeHtml(log.ip_address) + '</div>' +
            '<div style="margin-bottom:12px;"><span style="color:var(--fwmon-text-faint);display:block;font-size:0.75rem;text-transform:uppercase;">User Agent</span><div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:8px;font-size:0.85rem;word-break:break-all;color:var(--fwmon-text-faint);">' + escapeHtml(log.user_agent) + '</div></div>';
            
        body.innerHTML = parsedHtml;
        AC.openModal('audit-detail-modal');
    }

    function closeAuditDetail() { AC.closeModal('audit-detail-modal'); }

    // ---- Flows ----
    // ensureFlowFilterLists — populate the device + probe <select> dropdowns
    // and expose the cached lists to FwmonFlows via window.adminMainState
    // (so chip rendering can resolve `device_id=42` to "fw-edge-01"). Cached
    // after first fetch like the original loadFlows() did.
    function ensureFlowFilterLists() {
        var p = Promise.resolve();
        if (currentProbes.length === 0) {
            p = apiFetch(API_BASE + '/probes').then(function(pr) {
                currentProbes = pr && pr.data ? pr.data : [];
            });
        }
        return p.then(function() {
            if (currentDevices.length === 0) {
                return apiFetch(API_BASE + '/devices').then(function(dr) {
                    currentDevices = dr && dr.data ? dr.data : [];
                });
            }
        }).then(function() {
            // Sites list backs the NOC "View flows" site filter + its chip label.
            if (currentSites.length === 0) {
                return apiFetch(API_BASE + '/sites').then(function(sr) {
                    currentSites = sr && sr.data ? sr.data : [];
                }).catch(function() {});
            }
        }).then(function() {
            populateFilterProbes('flows-filter-probe');
            populateFilterDevices('flows-filter-device');
            populateFilterSites('flows-filter-site');
            // Surface to admin-flows.js for chip labels.
            window.adminMainState = window.adminMainState || {};
            window.adminMainState.devices = currentDevices;
            window.adminMainState.probes = currentProbes;
            window.adminMainState.sites = currentSites;
        });
    }

    function populateFilterProbes(selectId) {
        var sel = document.getElementById(selectId);
        if (!sel) return;
        var currentVal = sel.value;
        sel.innerHTML = '<option value="">All Probes</option>' + currentProbes.map(function(p) {
            return '<option value="' + p.id + '"' + (p.id == currentVal ? ' selected' : '') + '>' + escapeHtml(p.name) + '</option>';
        }).join('');
    }

    // Small adjunct marker for a retired device, rendered beside its name.
    function retiredMarker(dev) {
        return (dev && dev.retired_at) ? ' <span class="badge unknown" title="Retired">retired</span>' : '';
    }

    function populateFilterDevices(selectId) {
        var sel = document.getElementById(selectId);
        if (!sel) return;
        var currentVal = sel.value;
        // Retired devices stay selectable — their alerts/syslog are still here —
        // but are labelled so they read apart from the active fleet.
        sel.innerHTML = '<option value="">All Devices</option>' + currentDevices.map(function(d) {
            return '<option value="' + d.id + '"' + (d.id == currentVal ? ' selected' : '') + '>' + escapeHtml(d.name) + (d.retired_at ? ' (retired)' : '') + '</option>';
        }).join('');
    }

    function populateFilterSites(selectId) {
        var sel = document.getElementById(selectId);
        if (!sel) return;
        var currentVal = sel.value;
        sel.innerHTML = '<option value="">All Sites</option>' + currentSites.map(function(s) {
            return '<option value="' + s.id + '"' + (s.id == currentVal ? ' selected' : '') + '>' + escapeHtml(s.name) + '</option>';
        }).join('');
    }

    // Syslog auto-refresh — visibility-gated (v0.10.214, bundle C2). The
    // page-active check still applies so we don't run when on a different
    // admin tab, plus the new gate suspends when the whole browser tab is
    // hidden.
    var sysAutoRefreshEl = document.getElementById('syslog-auto-refresh');
    if (sysAutoRefreshEl) {
        sysAutoRefreshEl.addEventListener('change', function() {
            if (this.checked) {
                syslogRefreshTimer = AC.pollWhenVisible(function() {
                    // Silent: no overlay, and it never cancels a search in progress.
                    if (document.querySelector('#page-syslog.active')) loadSyslog({ fromPoll: true });
                }, 10000, { immediate: false });
            } else if (syslogRefreshTimer) {
                if (typeof syslogRefreshTimer.stop === 'function') syslogRefreshTimer.stop();
                else clearInterval(syslogRefreshTimer);
                syslogRefreshTimer = null;
            }
        });
    }

    // ---- Alerts ----
    var ALERTS_PAGE_SIZE = 10;

    // LC-32: "Show snoozed" toggle — re-query from page 1 whenever it flips.
    // buildAlertParams() reads the checkbox state on every fetch, so paging
    // and the bulk-ack "select all matching" filter stay consistent with it.
    var alertsShowSnoozedEl = document.getElementById('alerts-show-snoozed');
    if (alertsShowSnoozedEl) {
        alertsShowSnoozedEl.addEventListener('change', function() { loadAlerts(); });
    }
    var alertSelection = {}; // map id (string) -> true for currently-selected rows on the current page
    var selectAllMatchingMode = false; // true when user clicked "Select all N matching" — bulk-ack uses filter, not IDs

    function loadAlerts(opts) {
        opts = opts || {};
        // "Select all N matching" is bound to the FILTER: a changed filter must
        // drop it now, not when the new rows arrive, or an ack during/after a
        // slow or failed load would hit a different (possibly much larger) set.
        if (selectAllMatchingMode) selectAllMatchingMode = false;
        var loading = runFilterLoad('alerts', function(signal) {
            // Ensure the device + site lists are loaded so the filter dropdowns can be
            // populated (they back manual filtering and the deep-link chip labels).
            var needs = [];
            if (currentDevices.length === 0) {
                needs.push(apiFetch(API_BASE + '/devices', { signal: signal }).then(function(dr) { currentDevices = dr && dr.data ? dr.data : []; }));
            }
            if (currentSites.length === 0) {
                needs.push(apiFetch(API_BASE + '/sites', { signal: signal }).then(function(sr) { currentSites = sr && sr.data ? sr.data : []; }).catch(function() {}));
            }
            return Promise.all(needs).then(function() {
                populateAlertFilterOptions();
                return apiFetch(API_BASE + '/alerts?' + buildAlertParams(ALERTS_PAGE_SIZE), { signal: signal });
            });
        }, function(result) {
            var alerts = (result.data && result.data.alerts) ? result.data.alerts : [];
            var total = (result.data && result.data.total) ? result.data.total : 0;
            clearAlertSelection(); // the selection belongs to the rows being replaced
            renderAlertsTable(alerts, false);
            alertsOffset = alerts.length;
            updateAlertPagination(alerts.length, total);
            loadAlertCharts();
        }, { prev: opts.prev, state: opts.state, retry: function(p) { loadAlerts({ prev: p }); } });
        // Repaint the toolbar only AFTER the load is registered (runFilterLoad
        // starts it synchronously), so the banner sees it busy and does not
        // re-offer "select all"; and again when it settles (Cancel/error keep
        // the old rows, whose selection may be offered again).
        updateAlertBulkToolbar();
        if (loading && loading.then) loading.then(function() { updateAlertBulkToolbar(); runDeferredAlertsRefresh(); });
    }

    // (Silenced-sources panel removed in v0.11.93 — source suppression is now
    // unified under Event Rules; temporary flow_security rules show on that page
    // with an Expires column and are lifted by deleting the rule.)

    // refreshAlertsAtCurrentPage re-fetches the same page the user is currently
    // viewing. Used after single-ack and bulk-ack so the user doesn't get
    // bounced back to page 1. If the current page would be empty after the
    // refresh (because every visible row got acked and the filter is "unack"),
    // step back one page until we find content or hit page 1.
    var alertsRefreshDeferred = false;
    var alertsQuietRefreshRunning = false;
    function runDeferredAlertsRefresh() {
        if (!alertsRefreshDeferred || AC.chartLoadBusy('filter-alerts', true)) return;
        alertsRefreshDeferred = false;
        refreshAlertsAtCurrentPage({ quiet: true });
    }

    // opts.quiet: a deferred refresh after another load settled — no overlay,
    // so it neither flashes nor wipes that load's Cancel/Retry notice (the
    // rows it refreshes are the shown query's, which the notice describes).
    function refreshAlertsAtCurrentPage(opts) {
        // An ack/snooze from an alert opened on another page (the #alert/ID
        // deep link) must not run the Alerts page's load in the background —
        // its restore would rewrite THAT page's URL. The Alerts page reloads
        // when it is next shown.
        var alertsPage = document.getElementById('page-alerts');
        if (!alertsPage || !alertsPage.classList.contains('active')) return;
        // A filter load already running would be superseded (same key) by a
        // reload now. Defer: run once that load settles — if it is cancelled
        // or fails, the old rows stay and must show the ack.
        if (AC.chartLoadBusy('filter-alerts', true)) { alertsRefreshDeferred = true; return; }
        var pageSize = ALERTS_PAGE_SIZE;
        var pageEnd = alertsOffset; // current offset == end of current page
        var pageStart = Math.max(0, pageEnd - pageSize);

        function tryLoad(offset, signal) {
            return apiFetch(API_BASE + '/alerts?' + buildAlertParams(pageSize, shownQuery.alerts) + '&offset=' + offset, { signal: signal }).then(function(result) {
                if (!result) return null;
                var alerts = (result.data && result.data.alerts) ? result.data.alerts : [];
                if (alerts.length === 0 && offset > 0) {
                    // Page got empty (all rows acked). Try the previous page.
                    return tryLoad(Math.max(0, offset - pageSize), signal);
                }
                return { result: result, offset: offset };
            });
        }
        var refreshing = runFilterLoad('alerts', function(signal) { return tryLoad(pageStart, signal); }, function(got) {
            var alerts = (got.result.data && got.result.data.alerts) ? got.result.data.alerts : [];
            var total = (got.result.data && got.result.data.total) ? got.result.data.total : 0;
            renderAlertsTable(alerts, false);
            alertsOffset = got.offset + alerts.length;
            updateAlertPagination(alerts.length, total);
            loadAlertCharts();
        }, { snap: shownQuery.alerts, noOverlay: !!(opts && opts.quiet), retry: refreshAlertsAtCurrentPage });
        // An ack that arrived while THIS refresh ran was deferred; its refresh
        // runs now (its own query started before that ack committed).
        if (opts && opts.quiet) alertsQuietRefreshRunning = true;
        // The "select all matching" banner reads busy: repaint now that the
        // refresh is registered (as loadAlerts and alertsPage do).
        updateAlertBulkToolbar();
        if (refreshing && refreshing.then) refreshing.then(function(res) {
            if (opts && opts.quiet) alertsQuietRefreshRunning = false;
            // Interrupted by paging or a filter change (quiet or not): re-arm,
            // so if that load is cancelled or fails the ack still shows. (Not
            // when nothing took over — a page leave reloads on return.)
            if (res && res.superseded && AC.chartLoadBusy('filter-alerts', true)) alertsRefreshDeferred = true;
            updateAlertBulkToolbar();
            runDeferredAlertsRefresh();
        });
    }

    function clearAlertSelection() {
        alertSelection = {};
        updateAlertBulkToolbar();
    }

    function updateAlertBulkToolbar() {
        var ids = Object.keys(alertSelection).filter(function(k) { return alertSelection[k]; });
        var count = ids.length;
        var summary = document.getElementById('alerts-bulk-summary');
        var ackBtn = document.getElementById('alerts-bulk-ack-btn');
        var clearBtn = document.getElementById('alerts-bulk-clear-btn');
        var pageBox = document.getElementById('alerts-select-page');
        if (summary) {
            if (selectAllMatchingMode) {
                summary.textContent = 'All ' + alertTotalCount.toLocaleString() + ' matching alerts selected';
            } else {
                summary.textContent = count === 0 ? 'No alerts selected' : (count + ' alert' + (count === 1 ? '' : 's') + ' selected');
            }
        }
        if (ackBtn) ackBtn.disabled = count === 0 && !selectAllMatchingMode;
        if (clearBtn) clearBtn.disabled = count === 0 && !selectAllMatchingMode;
        // Sync the page-select checkbox state with row checkboxes on this page.
        if (pageBox) {
            var rowBoxes = document.querySelectorAll('#alerts-full-table tbody input[data-action="toggle-alert-selection"]');
            var checkedCount = 0;
            rowBoxes.forEach(function(b) { if (b.checked) checkedCount++; });
            pageBox.checked = rowBoxes.length > 0 && checkedCount === rowBoxes.length;
            pageBox.indeterminate = checkedCount > 0 && checkedCount < rowBoxes.length;
        }
        updateSelectAllMatchingBanner();
    }

    // updateSelectAllMatchingBanner shows the GitHub-style "Select all N matching"
    // prompt when the page-select checkbox is fully checked AND there are more
    // matching rows than fit on this page. Hides when no longer applicable.
    function updateSelectAllMatchingBanner() {
        var banner = document.getElementById('alerts-select-all-matching');
        if (!banner) return;
        var pageBox = document.getElementById('alerts-select-page');
        var pageFullySelected = pageBox && pageBox.checked && !pageBox.indeterminate;
        var hasMoreMatching = alertTotalCount > ALERTS_PAGE_SIZE;

        if (selectAllMatchingMode) {
            banner.style.display = '';
            banner.innerHTML =
                'All <strong>' + alertTotalCount.toLocaleString() + '</strong> matching alerts are selected. ' +
                '<a href="#" data-action="cancel-select-all-matching" style="color:var(--fwmon-accent);text-decoration:underline">Clear selection</a>';
            return;
        }
        if (pageFullySelected && hasMoreMatching && !AC.chartLoadBusy('filter-alerts', true)) {
            banner.style.display = '';
            banner.innerHTML =
                Object.keys(alertSelection).length + ' selected on this page. ' +
                '<a href="#" data-action="select-all-matching" style="color:var(--fwmon-accent);text-decoration:underline">' +
                'Select all ' + alertTotalCount.toLocaleString() + ' matching the current filter</a>';
            return;
        }
        banner.style.display = 'none';
        banner.innerHTML = '';
    }

    function enableSelectAllMatching() {
        // Not while a filter load runs: the count and the rows belong to the
        // previous filter, and the next result replaces them.
        if (AC.chartLoadBusy('filter-alerts', true)) return;
        selectAllMatchingMode = true;
        updateAlertBulkToolbar();
    }

    function cancelSelectAllMatching() {
        selectAllMatchingMode = false;
        // Also clear the per-row selection so the user starts fresh.
        var rowBoxes = document.querySelectorAll('#alerts-full-table tbody input[data-action="toggle-alert-selection"]');
        rowBoxes.forEach(function(b) { b.checked = false; });
        clearAlertSelection();
    }

    function bulkAckSelected() {
        var ids = Object.keys(alertSelection).filter(function(k) { return alertSelection[k]; }).map(function(k) { return parseInt(k, 10); });
        var count = selectAllMatchingMode ? alertTotalCount : ids.length;
        if (count === 0) return;
        var modal = document.getElementById('alerts-bulk-ack-modal');
        var label = 'Acknowledging ' + count.toLocaleString() + ' alert' + (count === 1 ? '' : 's');
        if (selectAllMatchingMode) label += ' (all matching the current filter)';
        document.getElementById('alerts-bulk-ack-count').textContent = label;
        document.getElementById('alerts-bulk-ack-notes').value = '';
        AC.openModal('alerts-bulk-ack-modal');
    }

    function confirmBulkAck() {
        var notes = document.getElementById('alerts-bulk-ack-notes').value || '';
        var btn = document.getElementById('alerts-bulk-ack-confirm');
        if (btn) btn.disabled = true;

        var promise;
        if (selectAllMatchingMode) {
            // Filter-based ack: server walks every row matching the current filter
            // (potentially thousands), so we don't have to ship IDs. The server
            // requires at least one filter as a safety guard against accidental
            // "ack everything in the DB" calls. When the user is bulk-acking from
            // the unfiltered view, default to acknowledged=false — the natural
            // meaning of "clear all alerts" is "ack the unacknowledged ones."
            // Re-acking already-acked rows would overwrite their existing notes,
            // which is rarely what an operator wants.
            // The SHOWN query (the rows the operator selected from), not the
            // live controls: those may name a filter still loading or failed.
            var params = buildAlertParams(0, shownQuery.alerts); // limit/offset are irrelevant for the UPDATE
            if (params.indexOf('acknowledged=') === -1) {
                params += '&acknowledged=false';
            }
            promise = apiFetch(API_BASE + '/alerts/bulk-acknowledge-filter?' + params, {
                method: 'POST',
                body: { notes: notes }
            });
        } else {
            var ids = Object.keys(alertSelection).filter(function(k) { return alertSelection[k]; }).map(function(k) { return parseInt(k, 10); });
            if (ids.length === 0) {
                if (btn) btn.disabled = false;
                return;
            }
            promise = apiFetch(API_BASE + '/alerts/bulk-acknowledge', {
                method: 'POST',
                body: { ids: ids, notes: notes }
            });
        }

        promise.then(function(result) {
            AC.closeModal('alerts-bulk-ack-modal');
            selectAllMatchingMode = false;
            clearAlertSelection();
            var n = (result && result.data && result.data.acknowledged) || 0;
            AC.showSuccess(n + ' alert' + (n === 1 ? '' : 's') + ' acknowledged');
            refreshAlertsAtCurrentPage();
        }).catch(function(e) {
            console.error('Bulk ack failed:', e);
            // Surface the server's error message if apiFetch attached one to
            // the rejection (e.g. "at least one filter is required"). Falls
            // back to the generic toast for opaque network errors.
            var detail = (e && (e.message || e.error)) || '';
            AC.showError(detail ? 'Bulk acknowledge failed: ' + detail : 'Bulk acknowledge failed');
        }).finally(function() {
            if (btn) btn.disabled = false;
        });
    }

    var alertTotalCount = 0;

    function updateAlertPagination(count, total) {
        alertTotalCount = total;
        var container = document.getElementById('alerts-pagination');
        if (!container) return;
        if (total === 0) {
            container.innerHTML = '';
            return;
        }
        var from = alertsOffset - count + 1;
        var to = alertsOffset;
        var totalPages = Math.ceil(total / 10);
        var currentPage = Math.ceil(alertsOffset / 10);
        container.innerHTML =
            '<span style="color:var(--fwmon-text-faint);">Showing ' + from + '-' + to + ' of ' + total.toLocaleString() + ' &nbsp;|&nbsp; </span>' +
            '<button class="btn secondary sm" data-action="prev-alerts"' + (currentPage <= 1 ? ' disabled' : '') + '>Prev</button> ' +
            '<span style="color:var(--fwmon-text-faint);">Page ' + currentPage + ' of ' + totalPages + ' &nbsp;</span>' +
            '<button class="btn secondary sm" data-action="next-alerts"' + (alertsOffset >= total ? ' disabled' : '') + '>Next</button>';
    }

    // The offset changes only when a page arrives (see runFilterLoad).
    function alertsPage(target) {
        // See syslogPage. A quiet ack refresh (no overlay, nothing on screen
        // says it runs) does not block paging: the new page reflects the ack.
        if (AC.chartLoadBusy('filter-alerts', true) && !alertsQuietRefreshRunning) return;
        var snap = shownQuery.alerts;
        var loading = runFilterLoad('alerts', function(signal) {
            return apiFetch(API_BASE + '/alerts?' + buildAlertParams(10, snap) + '&offset=' + target, { signal: signal });
        }, function(result) {
            var alerts = (result.data && result.data.alerts) ? result.data.alerts : [];
            var total = (result.data && result.data.total) ? result.data.total : 0;
            if (alerts.length === 0) return;
            renderAlertsTable(alerts, false);
            alertsOffset = target + alerts.length;
            updateAlertPagination(alerts.length, total);
        }, { snap: snap, retry: function() { alertsPage(target); } });
        // The "select all matching" banner reads busy: repaint once the load is
        // registered, and again when it settles.
        updateAlertBulkToolbar();
        if (loading && loading.then) loading.then(function() { updateAlertBulkToolbar(); runDeferredAlertsRefresh(); });
    }

    function prevAlerts() {
        if (alertsOffset <= 10) return;
        alertsPage(Math.max(0, alertsOffset - 20));
    }

    function nextAlerts() {
        alertsPage(alertsOffset);
    }

    // snap (optional) is a query snapshot — shownQuery.alerts — used by the
    // filter-based bulk ack so it acts on the query whose rows are ON SCREEN,
    // never on a filter that is still loading or failed to load.
    function buildAlertParams(limit, snap) {
        var parts = ['limit=' + limit];
        // Source filters from page state (getState), NOT the DOM selects: the
        // device/site dropdowns are populated asynchronously, so a deep-link like
        // /admin/alerts?device_id=42 must apply from URL state even before (or
        // without) the matching <option> existing. State is kept correct by
        // stateFromURL + bindAutoApply.
        var s = snap || (analyticsPages.alerts && analyticsPages.alerts.getState()) || {};
        if (s.hours && Number(s.hours) !== 24) parts.push('hours=' + s.hours);
        if (s.device_id) parts.push('device_id=' + encodeURIComponent(s.device_id));
        if (s.site_id) parts.push('site_id=' + encodeURIComponent(s.site_id));
        if (s.alert_type) parts.push('alert_type=' + encodeURIComponent(s.alert_type));
        if (s.severity) parts.push('severity=' + encodeURIComponent(s.severity));
        if (s.acknowledged) parts.push('acknowledged=' + encodeURIComponent(s.acknowledged));
        // LC-32: the server filters out snoozed alerts unless
        // include_snoozed=true (handlers_analytics.go applyAlertFilters).
        // The "Show snoozed" toggle is the only path to view/unsnooze them.
        var snoozed = document.getElementById('alerts-show-snoozed');
        var withSnoozed = (snap && snap.__extra !== undefined) ? !!snap.__extra : !!(snoozed && snoozed.checked);
        if (withSnoozed) parts.push('include_snoozed=true');
        return parts.join('&');
    }

    // populateAlertFilterOptions fills the device + site filter dropdowns from the
    // loaded lists and re-syncs each select's value to the current page state, so a
    // deep-link (?device_id / ?site_id) shows the matching option as selected even
    // though the options are populated after the analytics-page first paint.
    function populateAlertFilterOptions() {
        populateFilterDevices('alerts-filter-device');
        populateFilterSites('alerts-filter-site');
        var s = (analyticsPages.alerts && analyticsPages.alerts.getState()) || {};
        var dev = document.getElementById('alerts-filter-device');
        if (dev && s.device_id != null) dev.value = s.device_id;
        var site = document.getElementById('alerts-filter-site');
        if (site && s.site_id != null) site.value = s.site_id;
    }

    function getDeviceName(deviceId) {
        var dev = currentDevices.find(function(d) { return d.id === deviceId; });
        return dev ? escapeHtml(dev.name) : 'DEV-' + deviceId;
    }

    function renderAlertsTable(alerts, append) {
        var tbody = document.querySelector('#alerts-full-table tbody');
        // Reset selection state and the header checkbox state. Do this BEFORE
        // setting innerHTML so the header `pageBox` doesn't carry its previous
        // checked state across page navigations (which is visually wrong —
        // none of the *new* row checkboxes are checked).
        if (!append) {
            alertSelection = {};
            // Don't try to read row boxes here — they're about to be replaced.
            // Just force the header to a known state.
            var pageBox = document.getElementById('alerts-select-page');
            if (pageBox) { pageBox.checked = false; pageBox.indeterminate = false; }
            selectAllMatchingMode = false;
            updateSelectAllMatchingBanner();
        }
        var html = alerts.map(function(a) {
            var statusCol = '';
            // Already-acked rows can't be re-selected from the bulk toolbar (but
            // appear in the page so the user can still see notes/timestamps).
            var canSelect = !a.acknowledged && !a.suppressed;
            var checkboxCell = canSelect
                ? '<td><input type="checkbox" data-action="toggle-alert-selection" data-id="' + a.id + '"></td>'
                : '<td></td>';
            // Snooze badge (v0.10.218, bundle G2): operator sees at-a-
            // glance which rows are currently snoozed. Snoozed rows are
            // only visible when the operator opts in via the "Show
            // snoozed" checkbox in the filter bar (LC-32) — the server
            // default filters them out. Rows are muted, show the wake-up
            // time, and carry an inline Unsnooze so a fat-fingered
            // 720-hour snooze is a one-click reversal.
            var snoozedActive = !!(a.snoozed_until && (new Date(a.snoozed_until).getTime() > Date.now()));
            // F12: alerts grouped under an incident carry a chip so the storm
            // reads as one story (notification was muted for children).
            // LC-35: the chip is clickable — opens the incident detail modal.
            var incidentChip = a.incident_id
                ? ' <span class="badge critical" style="opacity:0.85;cursor:pointer;" data-action="show-incident" data-id="' + a.incident_id + '" title="Grouped under incident #' + a.incident_id + ' — individual notification muted. Click for incident detail.">INC#' + a.incident_id + '</span>'
                : '';
            if (a.suppressed) {
                statusCol = '<span class="badge unknown">MAINT</span>';
            } else if (snoozedActive) {
                statusCol = '<span class="badge warning" title="Until ' + escapeHtml(formatDate(a.snoozed_until)) + '">SNOOZED</span>' +
                    '<span style="font-size:0.72rem;color:var(--fwmon-text-faint);margin-left:6px;white-space:nowrap;">until ' + escapeHtml(formatDate(a.snoozed_until)) + '</span>' +
                    ' <button class="btn secondary sm" data-action="unsnooze-alert" data-min-role="operator" data-id="' + a.id + '">Unsnooze</button>';
            } else if (a.resolved_at) {
                // Auto-cleared by a recovery signal (device back online, interface up,
                // etc.). These rows are also acknowledged, so this branch MUST precede
                // the acknowledged branch to show RESOLVED instead of a generic ACK.
                statusCol = '<span class="badge online" title="' + escapeHtml('Auto-cleared ' + formatDate(a.resolved_at) + (a.notes ? ' — ' + a.notes : '')) + '">RESOLVED</span>';
            } else if (a.acknowledged) {
                statusCol = '<span class="badge info" title="' + escapeHtml((a.acknowledged_at ? formatDate(a.acknowledged_at) : '') + (a.notes ? ' — ' + a.notes : '')) + '">ACK</span>';
            } else {
                statusCol = '<button class="btn sm" data-action="show-ack-modal" data-min-role="operator" data-id="' + a.id + '">Ack</button>';
            }
            // Cross-page nav (v0.10.215, bundle E2): the device cell links
            // straight to that device's detail page so an alerts triage
            // session is one click to context.
            var dev = currentDevices.find(function(d) { return d.id === a.device_id; });
            var devName = a.device_name || (dev ? dev.name : ('DEV-' + a.device_id));
            // Retired adjunct marker sits BESIDE the name link (never inside the
            // Type badge); DEV-<id> remains only for ids no longer in the list.
            var deviceCell = a.device_id
                ? AC.deviceLink(a.device_id, devName) + retiredMarker(dev)
                : (a.device_name ? escapeHtml(a.device_name)
                    : (a.alert_type === 'SFLOW_SECURITY_DIGEST'
                        ? '<span style="color:var(--fwmon-text-faint);" title="Site-wide storm rollup — many sources, no single device">Site-wide</span>'
                        : SERVER_ALERT_TYPES[a.alert_type]
                            ? '<span style="color:var(--fwmon-text-faint);" title="The Firewall-Mon server itself, not a monitored device">Firewall-Mon server</span>'
                            : ''));
            var siteCell = a.site_name ? escapeHtml(a.site_name) : '<span style="color:var(--fwmon-text-faint);">—</span>';
            // Type cell is a SINGLE badge with the full alert_type (e.g.
            // SFLOW_SECURITY_DIGEST) — no nested "badge inside a badge". The
            // incident reference (INC#N) sits BESIDE the type badge, not inside it.
            // Muted opacity marks snoozed rows apart from live ones (LC-32).
            return '<tr class="alert-row" data-id="' + a.id + '"' + (snoozedActive ? ' style="opacity:0.55;"' : '') + '>' +
                checkboxCell +
                '<td style="white-space:nowrap;">' + formatDate(a.timestamp) + '</td>' +
                '<td>' + deviceCell + '</td>' +
                '<td>' + siteCell + '</td>' +
                '<td><span class="badge ' + escapeHtml(a.severity) + '">' + escapeHtml(a.alert_type) + '</span>' + incidentChip + '</td>' +
                '<td><span class="badge ' + escapeHtml(a.severity) + '">' + escapeHtml(a.severity).toUpperCase() + '</span></td>' +
                '<td class="expandable-msg">' + escapeHtml(a.message) + '</td>' +
                '<td>' + statusCol + '</td>' +
            '</tr>';
        }).join('');
        if (append) tbody.innerHTML += html;
        else tbody.innerHTML = html || '<tr><td colspan="7" class="empty-state">No alerts</td></tr>';
    }

    function showAlertDetail(id) {
        apiFetch(API_BASE + '/alerts/' + id).then(function(result) {
            if (!result || !result.data) return;
            // GetAlert now returns {alert, detections}; tolerate the older bare shape.
            var a = (result.data && result.data.alert) ? result.data.alert : result.data;
            var linkedDetections = (result.data && result.data.detections) || [];
            var body = document.getElementById('alert-detail-body');
            var sevClass = (a.severity || 'info').toLowerCase();
            var statusHtml = '';
            // Snoozed state (v0.10.218, bundle G2) — surface as its own
            // status, with an Unsnooze button. Snooze is orthogonal to
            // acknowledged: a snoozed-then-acked alert is still acked.
            var snoozedActive = !!(a.snoozed_until && (new Date(a.snoozed_until).getTime() > Date.now()));
            // F12: alerts grouped under an incident carry a chip so the storm
            // reads as one story (notification was muted for children).
            // LC-35: clickable — opens the incident detail modal on top.
            var incidentChip = a.incident_id
                ? ' <span class="badge critical" style="opacity:0.85;cursor:pointer;" data-action="show-incident" data-id="' + a.incident_id + '" title="Grouped under incident #' + a.incident_id + ' — individual notification muted. Click for incident detail.">INC#' + a.incident_id + '</span>'
                : '';
            if (a.suppressed) {
                statusHtml = '<span class="badge unknown">SUPPRESSED (MAINT)</span>';
            } else if (snoozedActive) {
                statusHtml =
                    '<span class="badge warning">SNOOZED until ' + escapeHtml(formatDate(a.snoozed_until)) + '</span>' +
                    '<button class="btn secondary sm" style="margin-left:8px;" data-action="unsnooze-alert" data-min-role="operator" data-id="' + a.id + '">Unsnooze</button>';
                if (a.snoozed_by || a.snoozed_reason) {
                    statusHtml += '<div style="margin-top:8px;font-size:0.8rem;color:var(--fwmon-text-faint);">';
                    if (a.snoozed_by) statusHtml += 'By: ' + escapeHtml(a.snoozed_by);
                    if (a.snoozed_reason) statusHtml += '<br>Reason: ' + escapeHtml(a.snoozed_reason);
                    statusHtml += '</div>';
                }
            } else if (a.resolved_at) {
                // Auto-cleared by a recovery signal — no operator action needed.
                // Precedes the acknowledged branch because auto-resolved rows are
                // also acknowledged.
                statusHtml = '<span class="badge online">RESOLVED (AUTO-CLEARED)</span>';
                statusHtml += '<div style="margin-top:8px;font-size:0.8rem;color:var(--fwmon-text-faint);">';
                statusHtml += 'Resolved at: ' + formatDate(a.resolved_at);
                if (a.notes) statusHtml += '<br>' + escapeHtml(a.notes);
                statusHtml += '</div>';
            } else if (a.acknowledged) {
                statusHtml = '<span class="badge info">ACKNOWLEDGED</span>';
                if (a.acknowledged_at || a.notes) {
                    statusHtml += '<div style="margin-top:8px;font-size:0.8rem;color:var(--fwmon-text-faint);">';
                    if (a.acknowledged_at) statusHtml += 'At: ' + formatDate(a.acknowledged_at);
                    if (a.notes) statusHtml += '<br>Notes: ' + escapeHtml(a.notes);
                    statusHtml += '</div>';
                }
            } else {
                // Open alert — offer both Acknowledge (close it) and
                // Snooze (postpone surfacing).
                statusHtml =
                    '<button class="btn sm" data-action="show-ack-modal" data-min-role="operator" data-id="' + a.id + '">Acknowledge</button>' +
                    ' <button class="btn secondary sm" data-action="snooze-alert" data-min-role="operator" data-id="' + a.id + '">Snooze</button>';
            }
            // Build an Event Rule from this alert (admin-only). The endpoint decides
            // whether the alert type is rule-suppressible; on click we route to the
            // Event Rules editor pre-filled, or explain why it can't be ruled.
            statusHtml +=
                ' <button class="btn secondary sm" data-action="suppress-with-rule" data-min-role="admin" data-id="' + a.id + '">Suppress with a rule</button>' +
                ' <button class="btn secondary sm" data-action="customize-with-rule" data-min-role="admin" data-id="' + a.id + '">Customize with a rule</button>';

            // The event-rules refactor stores the firing rule's NAME in
            // metric_name, so the old equality test was dead. Gate on the
            // syslog-sourced alert types instead.
            var isSyslogAlert = ['SYSLOG_EMERGENCY', 'SYSLOG_CRITICAL', 'SYSLOG_ALERT', 'LOG_RULE_MATCH'].indexOf(a.alert_type) !== -1;
            var parsedMsg = null;
            if (isSyslogAlert && a.message) {
                parsedMsg = parseFortiGateLog(a.message);
            }

            // Cross-page nav (v0.10.215, bundle E3): the device row in the
            // alert-detail modal is a link to the device-detail page, and
            // we surface two extra context-jumps so an operator triaging
            // an alert can pivot to "all alerts for this device" or "all
            // syslog around this time" in one click.
            var devForAlert = currentDevices.find(function(d) { return d.id === a.device_id; });
            // Prefer the server-resolved device NAME (works even for devices not in
            // the currently-loaded list); fall back to the local list, then a stub.
            var devName = a.device_name || (devForAlert ? devForAlert.name : ('DEV-' + a.device_id));
            var devLinkHtml = a.device_id
                ? AC.deviceLink(a.device_id, devName) + retiredMarker(devForAlert)
                : (a.device_name || (a.alert_type === 'SFLOW_SECURITY_DIGEST' ? 'Site-wide'
                    : SERVER_ALERT_TYPES[a.alert_type] ? 'Firewall-Mon server' : 'Unknown'));
            // The analytics pages use device_id (not device) as their state
            // key — see FwmonControls.attachAnalyticsPage descriptors below.
            var deviceAlertsLink = a.device_id
                ? ' ' + AC.filterLink('alerts', { device_id: a.device_id }, 'All alerts',
                    { title: 'Show all alerts from this device' })
                : '';
            var deviceSyslogLink = (a.device_id && devForAlert)
                ? ' ' + AC.filterLink('syslog', { device_id: a.device_id }, 'Related syslog',
                    { title: 'Show syslog entries from this device' })
                : '';
            var headerHtml =
                '<div style="margin-bottom:16px;">' +
                    '<div style="display:flex;gap:8px;align-items:center;margin-bottom:12px;">' +
                        '<span class="badge ' + sevClass + '" style="font-size:0.9rem;padding:4px 12px;">' + (a.severity || 'UNKNOWN').toUpperCase() + '</span>' +
                        '<span style="color:var(--fwmon-accent);font-weight:600;">' + escapeHtml(a.alert_type || 'ALERT') + '</span>' +
                        incidentChip +
                    '</div>' +
                    '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:4px 16px;">' +
                        '<div><span style="color:var(--fwmon-text-faint);">Time:</span> ' + formatDate(a.timestamp) + '</div>' +
                        '<div><span style="color:var(--fwmon-text-faint);">Device:</span> ' + devLinkHtml + '</div>' +
                        '<div><span style="color:var(--fwmon-text-faint);">Site:</span> ' + escapeHtml(a.site_name || '—') + '</div>' +
                        '<div><span style="color:var(--fwmon-text-faint);">Policy:</span> ' + (a.policy_id ? 'ID ' + a.policy_id : 'N/A') + '</div>' +
                    '</div>' +
                    (deviceAlertsLink || deviceSyslogLink ?
                        '<div style="margin-top:10px;font-size:0.8rem;color:var(--fwmon-text-faint);display:flex;gap:14px;flex-wrap:wrap;">' +
                        '<span>Drill into:</span>' +
                        deviceAlertsLink + deviceSyslogLink +
                        '</div>' : '') +
                '</div>';

            var metricHtml = '';
            if (a.metric_name || a.threshold || a.current_value) {
                metricHtml =
                    '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;margin-bottom:12px;">' +
                        '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:8px;">Metric Info</div>' +
                        '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:4px 16px;">' +
                            (a.metric_name ? '<div><span style="color:var(--fwmon-text-faint);">Metric:</span> <span style="font-family:monospace;">' + escapeHtml(a.metric_name) + '</span></div>' : '') +
                            (a.threshold ? '<div><span style="color:var(--fwmon-text-faint);">Threshold:</span> ' + a.threshold + '</div>' : '') +
                            (a.current_value ? '<div><span style="color:var(--fwmon-text-faint);">Current:</span> <span style="color:var(--fwmon-sig-crit);font-weight:600;">' + a.current_value + '</span></div>' : '') +
                        '</div>' +
                    '</div>';
            }

            var msgHtml = '';
            if (isSyslogAlert && parsedMsg && parsedMsg.type) {
                var f = parsedMsg.fields;
                var typeBadge = '<span class="badge ' + (parsedMsg.type === 'TRAFFIC' ? 'info' : (parsedMsg.type === 'IPS' ? 'error' : (parsedMsg.type === 'AV' ? 'critical' : 'warning'))) + '">' + escapeHtml(parsedMsg.type) + '</span>';
                msgHtml =
                    '<div style="background:var(--fwmon-card-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;margin-bottom:12px;">' +
                        '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:8px;">Parsed Syslog Fields</div>' +
                        '<div style="margin-bottom:8px;">' + typeBadge +
                            (parsedMsg.subtype ? ' <span style="color:var(--fwmon-text-faint);">/ ' + escapeHtml(parsedMsg.subtype) + '</span>' : '') +
                        '</div>' +
                        '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:4px 16px;">';
                var keyFields = ['srcip', 'srcport', 'dstip', 'dstport', 'proto', 'action', 'sentbyte', 'rcvdbyte', 'duration', 'iface', 'policyid', 'vd', 'sessionid', 'srcintf', 'dstintf', 'hostname', 'logid', 'app', 'appid', 'apprisk', 'virus', 'file', 'sig_name', 'service', 'ha_role'];
                var fieldLabels = {'srcip':'Src IP','srcport':'Src Port','dstip':'Dst IP','dstport':'Dst Port','proto':'Protocol','action':'Action','sentbyte':'Sent Bytes','rcvdbyte':'Rcvd Bytes','duration':'Duration (s)','iface':'Interface','policyid':'Policy ID','vd':'VDOM','sessionid':'Session ID','srcintf':'Src Intf','dstintf':'Dst Intf','hostname':'Hostname','logid':'Log ID','app':'Application','appid':'App ID','apprisk':'App Risk','virus':'Virus','file':'File','sig_name':'Signature','service':'Service','ha_role':'HA Role'};
                keyFields.forEach(function(key) {
                    if (f[key] !== undefined && f[key] !== '') {
                        var label = fieldLabels[key] || key;
                        var val = f[key];
                        var valHtml = '';
                        if (key === 'srcip' || key === 'dstip') {
                            valHtml = '<span style="font-family:monospace;">' + AC.ipRef(val) + '</span>';
                        } else if (key === 'action') {
                            var actClass = val === 'accept' || val === 'pass' || val === 'detected' ? 'up' : (val === 'deny' || val === 'drop' || val === 'blocked' ? 'down' : 'warning');
                            valHtml = '<span class="badge ' + actClass + '">' + escapeHtml(val.toUpperCase()) + '</span>';
                        } else if (key === 'apprisk') {
                            var riskClass = val === 'very-high' || val === 'high' ? 'down' : (val === 'medium' ? 'warning' : 'up');
                            valHtml = '<span class="badge ' + riskClass + '">' + escapeHtml(val.toUpperCase()) + '</span>';
                        } else {
                            valHtml = escapeHtml(val);
                        }
                        msgHtml += '<div><span style="color:var(--fwmon-text-faint);">' + escapeHtml(label) + ':</span> ' + valHtml + '</div>';
                    }
                });
                msgHtml += '</div></div>';
                msgHtml +=
                    '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;">' +
                        '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:6px;">Raw Syslog Message</div>' +
                        '<div style="font-family:monospace;font-size:0.85rem;color:var(--fwmon-text-dim);white-space:pre-wrap;word-break:break-all;">' + escapeHtml(a.message || '') + '</div>' +
                    '</div>';
            } else {
                msgHtml =
                    '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;margin-bottom:12px;">' +
                        '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:6px;">Message</div>' +
                        '<div style="font-family:monospace;font-size:0.85rem;color:var(--fwmon-text-dim);white-space:pre-wrap;word-break:break-all;">' + escapeHtml(a.message || '') + '</div>' +
                    '</div>';
            }

            // Linked flows/detectors (sFlow single-feed): the flows and detectors
            // behind a consolidated security alert, so the operator sees exactly
            // what and where without hunting the sFlow page.
            // v0.11.46: source silencing is offered on the consolidated security
            // alert and its storm digest. For a digest the linked detections are the
            // storm's OFFENDER list, each row silenceable, plus a "Silence all".
            var suppressible = a.alert_type === 'SFLOW_SECURITY' || a.alert_type === 'SFLOW_SECURITY_DIGEST';
            var isDigest = a.alert_type === 'SFLOW_SECURITY_DIGEST';
            var flowsHtml = '';
            if (linkedDetections.length) {
                var flowsTitle = isDigest ? 'Offenders in this storm (' + linkedDetections.length + ' flagged)' : 'Flows &amp; detectors behind this alert';
                // No blanket "silence all" — that would mute brand-new attackers of
                // the detector too. Each offender is suppressed individually below,
                // creating a per-source temporary Event Rule.
                var silenceAllBtn = '';
                flowsHtml = '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;margin-bottom:12px;">' +
                    '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:8px;">' + flowsTitle + silenceAllBtn + '</div>';
                linkedDetections.forEach(function(d, idx) {
                    var route = AC.ipRef(d.src_addr || '?') + ' → ' + (d.dst_addr ? AC.ipRef(d.dst_addr, { port: d.dst_port }) : 'many');
                    var threatLink = d.src_addr
                        ? ' <a href="/admin/threat-intel?q=' + encodeURIComponent(d.src_addr) + '" style="color:var(--fwmon-accent);font-size:0.75rem;" title="Look this source up in Threat Intelligence">threat intel ↗</a>'
                        : '';
                    // "Show sampled packets" surfaces the actual flow rows behind the
                    // "N bytes sampled" figure (lazy — one fetch per detection).
                    var pktBtn = d.src_addr
                        ? ' <button type="button" class="btn secondary sm" data-alert-flows="' + idx + '"' +
                          ' data-src="' + escapeHtml(d.src_addr) + '" data-dst="' + escapeHtml(d.dst_addr || '') + '"' +
                          ' data-dport="' + escapeHtml(String(d.dst_port || '')) + '" style="font-size:0.72rem;">Show sampled packets</button>'
                        : '';
                    var silenceBtn = (suppressible && d.src_addr && !a.resolved_at)
                        ? ' <button type="button" class="btn secondary sm" data-action="suppress-source" data-min-role="admin" data-id="' + a.id + '" data-src="' + escapeHtml(d.src_addr) + '" data-digest="' + (isDigest ? '1' : '') + '" style="font-size:0.72rem;" title="Create a temporary Event Rule suppressing this source">Suppress source</button>'
                        : '';
                    flowsHtml +=
                        '<div style="display:flex;gap:8px;align-items:center;padding:3px 0;font-family:monospace;font-size:0.85rem;flex-wrap:wrap;">' +
                            '<span class="badge ' + escapeHtml((d.severity || 'info')) + '">' + escapeHtml(d.detector || '') + '</span>' +
                            '<span style="color:var(--fwmon-text-dim);">' + route + '</span>' +
                            threatLink + pktBtn + silenceBtn +
                        '</div>' +
                        '<div id="alert-flows-' + idx + '" style="display:none;margin:2px 0 6px;overflow:auto;"></div>';
                });
                flowsHtml += '</div>';
            }

            body.innerHTML = headerHtml + metricHtml + flowsHtml + msgHtml +
                '<div style="margin-top:12px;">' + statusHtml + '</div>';
            AC.enrichIps(body);
            AC.openModal('alert-detail-modal');

            // Lazy "Show sampled packets" — bound once on the persistent body
            // element (innerHTML is replaced each open, but this listener survives).
            if (body && !body.__alertFlowsBound) {
                body.__alertFlowsBound = true;
                body.addEventListener('click', function(ev) {
                    var btn = ev.target.closest && ev.target.closest('[data-alert-flows]');
                    if (!btn) return;
                    var box = document.getElementById('alert-flows-' + btn.getAttribute('data-alert-flows'));
                    if (!box) return;
                    if (box.style.display !== 'none') { box.style.display = 'none'; return; }
                    box.style.display = 'block';
                    if (box.getAttribute('data-loaded')) return;
                    box.setAttribute('data-loaded', '1');
                    box.innerHTML = '<div style="color:var(--fwmon-text-faint);padding:6px;">Loading…</div>';
                    var q = API_BASE + '/flows?limit=25&hours=168&src_addr=' + encodeURIComponent(btn.getAttribute('data-src') || '');
                    var dst = btn.getAttribute('data-dst'); if (dst) q += '&dst_addr=' + encodeURIComponent(dst);
                    var dport = btn.getAttribute('data-dport'); if (dport) q += '&dst_port=' + encodeURIComponent(dport);
                    apiFetch(q).then(function(res) {
                        box.innerHTML = AC.flowSamplesTable((res && res.data) || []);
                        AC.enrichIps(box);
                    }).catch(function() {
                        box.innerHTML = '<div style="color:var(--fwmon-sig-crit);padding:6px;">Failed to load samples.</div>';
                        box.removeAttribute('data-loaded');
                    });
                });
            }
        }).catch(function(err) {
            console.error('Failed to load alert detail:', err);
            AC.showError('Failed to load alert detail');
        });
    }
    function closeAlertDetail() { AC.closeModal('alert-detail-modal'); }

    // ---- Incident detail (LC-35) ----
    // The poller's correlator groups alert storms into incidents (F12). The
    // server exposes two read-only endpoints: GET /admin/api/incidents
    // (paginated list, id DESC) and GET /admin/api/incidents/:id/alerts
    // (member alerts, capped at 500). There is NO single-incident GET, so the
    // header metadata is resolved by scanning the most recent 500 incidents;
    // if the incident is older than that window the modal still renders the
    // member alerts with a bare "#N" header.
    function showIncidentDetail(incidentId) {
        Promise.all([
            apiFetch(API_BASE + '/incidents?limit=500').catch(function() { return null; }),
            apiFetch(API_BASE + '/incidents/' + incidentId + '/alerts')
        ]).then(function(results) {
            var incs = (results[0] && results[0].data && results[0].data.incidents) || [];
            var inc = incs.find(function(i) { return i.id === incidentId; }) || null;
            var alerts = (results[1] && results[1].data) || [];

            document.getElementById('incident-detail-modal-title').textContent = 'Incident #' + incidentId;
            var body = document.getElementById('incident-detail-body');

            var headerHtml = '';
            if (inc) {
                var open = !inc.resolved_at;
                var sevClass = (inc.severity || 'info').toLowerCase();
                headerHtml =
                    '<div style="margin-bottom:16px;">' +
                        '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">' +
                            '<span class="badge ' + (open ? 'critical' : 'online') + '">' + (open ? 'OPEN' : 'RESOLVED') + '</span>' +
                            '<span class="badge ' + escapeHtml(sevClass) + '">' + escapeHtml((inc.severity || 'unknown')).toUpperCase() + '</span>' +
                            '<span style="font-weight:600;color:var(--fwmon-text);">' + escapeHtml(inc.title || ('Incident #' + incidentId)) + '</span>' +
                        '</div>' +
                        '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:4px 16px;">' +
                            '<div><span style="color:var(--fwmon-text-faint);">Started:</span> ' + (inc.started_at ? formatDate(inc.started_at) : '—') + '</div>' +
                            '<div><span style="color:var(--fwmon-text-faint);">Resolved:</span> ' + (inc.resolved_at ? formatDate(inc.resolved_at) : 'still open') + '</div>' +
                            '<div><span style="color:var(--fwmon-text-faint);">Device:</span> ' + (inc.device_id ? AC.deviceLink(inc.device_id, getDeviceName(inc.device_id)) : '—') + '</div>' +
                            '<div><span style="color:var(--fwmon-text-faint);">Grouped alerts:</span> ' + (inc.alert_count || alerts.length) + '</div>' +
                        '</div>' +
                    '</div>';
            } else {
                headerHtml =
                    '<div style="margin-bottom:16px;color:var(--fwmon-text-faint);font-size:0.82rem;">' +
                        'Incident metadata not available (older than the 500 most recent incidents) — showing member alerts.' +
                    '</div>';
            }

            var rowsHtml = alerts.map(function(al) {
                return '<tr>' +
                    '<td style="white-space:nowrap;">' + formatDate(al.timestamp) + '</td>' +
                    '<td><span class="badge ' + escapeHtml(al.severity) + '">' + escapeHtml(al.alert_type) + '</span></td>' +
                    '<td>' + escapeHtml(al.message || '') + '</td>' +
                '</tr>';
            }).join('') || '<tr><td colspan="3" class="empty-state">No member alerts</td></tr>';

            body.innerHTML = headerHtml +
                '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:6px;">Member alerts (notifications muted while grouped)</div>' +
                '<div class="table-wrap" style="max-height:45vh;">' +
                    '<table>' +
                        '<thead><tr><th>Time</th><th>Type</th><th>Message</th></tr></thead>' +
                        '<tbody>' + rowsHtml + '</tbody>' +
                    '</table>' +
                '</div>';

            AC.openModal('incident-detail-modal');
        }).catch(function(e) {
            console.error('Failed to load incident detail:', e);
            AC.showError('Failed to load incident #' + incidentId);
        });
    }

    function closeIncidentDetail() { AC.closeModal('incident-detail-modal'); }

    function showAckModal(id) {
        document.getElementById('ack-alert-id').value = id;
        document.getElementById('ack-notes').value = '';
        AC.openModal('ack-modal');
    }

    function closeAckModal() {
        AC.closeModal('ack-modal');
    }

    function acknowledgeAlert(id, notes) {
        var body = notes ? {acknowledged: true, notes: notes} : {acknowledged: true};
        apiFetch(API_BASE + '/alerts/' + id + '/acknowledge', {method:'POST', body: body}).then(function() {
            closeAckModal();
            // Stay on the user's current page rather than bouncing to page 1.
            refreshAlertsAtCurrentPage();
            AC.showSuccess('Alert acknowledged');
        }).catch(function(e) {
            console.error('Failed to acknowledge alert:', e);
            AC.showError('Failed to acknowledge alert');
        });
    }

    // Snooze flow (v0.10.218, bundle G2). Uses prompt() rather than a
    // dedicated modal — the friction is intentional, snooze is a self-
    // serve action and a full modal is overkill. Hours are clamped
    // server-side to [1, 720]; we accept anything parseable here.
    function showSnoozePrompt(id) {
        var hoursStr = window.prompt('Snooze this alert for how many hours?\n(1 hour to 720 hours / 30 days)', '4');
        if (hoursStr == null) return; // operator cancelled
        var hours = parseInt(hoursStr, 10);
        if (!isFinite(hours) || hours < 1) {
            AC.showError('Enter a positive number of hours');
            return;
        }
        var reason = window.prompt('Optional reason for the audit log (leave blank to skip):', '') || '';
        apiFetch(API_BASE + '/alerts/' + id + '/snooze', {
            method: 'POST',
            body: { hours: hours, reason: reason }
        }).then(function(res) {
            closeAlertDetail();
            refreshAlertsAtCurrentPage();
            var until = res && res.data && res.data.snoozed_until;
            AC.showSuccess('Alert snoozed' + (until ? ' until ' + formatDate(until) : ''));
        }).catch(function(e) {
            console.error('Failed to snooze alert:', e);
            AC.showError('Failed to snooze alert: ' + (e.message || ''));
        });
    }

    function unsnoozeAlert(id) {
        apiFetch(API_BASE + '/alerts/' + id + '/unsnooze', { method: 'POST' }).then(function() {
            closeAlertDetail();
            refreshAlertsAtCurrentPage();
            AC.showSuccess('Alert unsnoozed');
        }).catch(function(e) {
            console.error('Failed to unsnooze alert:', e);
            AC.showError('Failed to unsnooze alert');
        });
    }

    // Build an Event Rule from an alert (v0.11.88): ask the server for a suggested
    // suppress/customize rule for this alert's class, then hand off to the Event
    // Rules editor pre-filled — or explain why the type can't be ruled. The editor
    // is the review/save step. mode: 'suppress' | 'customize'.
    function createRuleFromAlert(id, mode) {
        apiFetch(API_BASE + '/alerts/' + id + '/suggested-rule').then(function(resp) {
            var d = resp && resp.data ? resp.data : null;
            if (!d) { AC.showError('Could not build a rule from this alert'); return; }
            if (!d.supported) {
                AC.showError(d.reason || 'Event rules do not apply to this alert type.');
                return;
            }
            var stash = { action: mode === 'customize' ? 'alert' : 'suppress' };
            // v48 layering honesty: surfaced by the builder on open.
            if (d.scope_warning) stash.scope_warning = d.scope_warning;
            if (mode === 'customize' && d.existing_rule_id) {
                stash.editId = d.existing_rule_id; // open the firing rule itself, not a near-duplicate
            } else {
                // A suppress rule drops the source only next cycle, so ack the open
                // alert on save (F3). Carried through the prefill to the rule editor.
                if (mode !== 'customize' && d.rule) { d.rule.ack_alert_id = id; }
                stash.rule = d.rule;
            }
            try { sessionStorage.setItem('fwmon_rule_prefill', JSON.stringify(stash)); } catch (e) { /* ignore */ }
            window.location.href = '/admin/event-rules';
        }).catch(function(e) {
            AC.showError('Failed to build rule: ' + e.message);
        });
    }

    // Suppress a specific offending source behind an sFlow security alert by
    // creating a TEMPORARY flow_security Event Rule (the unified replacement for the
    // old Silence-Source path). Opens the Event Rules builder prefilled with a
    // source_ip match + 24h expiry; the alert is acked once the rule is saved.
    function suppressSource(id, src, isDigest) {
        var rule = {
            source: 'flow_security',
            action: 'suppress',
            match_json: JSON.stringify({ op: 'eq', field: 'source_ip', value: src }),
            suggested_name: 'Suppress ' + src,
            expires_hours: 24
        };
        // Ack the originating alert only for a per-source alert — acking the whole
        // storm digest would drop its OTHER offenders off the open queue.
        if (!isDigest) { rule.ack_alert_id = id; }
        try { sessionStorage.setItem('fwmon_rule_prefill', JSON.stringify({ action: 'suppress', rule: rule })); } catch (e) { /* ignore */ }
        window.location.href = '/admin/event-rules';
    }

    var ackForm = document.getElementById('ack-form');
    if (ackForm) {
        ackForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var id = parseInt(document.getElementById('ack-alert-id').value);
            var notes = document.getElementById('ack-notes').value;
            acknowledgeAlert(id, notes);
        });
    }

    function loadAlertCharts() {
        var s = analyticsPages.alerts && analyticsPages.alerts.getState();
        var hoursParam = (s && s.hours) ? ('?hours=' + s.hours) : '';
        var hrs = (s && s.hours) ? Number(s.hours) : 24;
        runFilterLoad('alerts-charts', function(signal) {
            return apiFetch(API_BASE + '/alerts/stats' + hoursParam, { signal: signal });
        }, function(result) {
            if (!result.data) return;
            // The title names the range drawn, so it changes with the data.
            var chartTitle = document.getElementById('alerts-trend-title');
            if (chartTitle) chartTitle.textContent = 'Alert Trend (' + analyticsRangeLabel(hrs) + ')';
            var d = result.data;
            document.getElementById('alerts-total').textContent = (d.total || 0).toLocaleString();
            var crit = 0, warn = 0, inf = 0;
            (d.by_severity || []).forEach(function(s) {
                if (s.key === 'critical') crit += s.count;
                else if (s.key === 'warning') warn += s.count;
                else inf += s.count;
            });
            document.getElementById('alerts-critical').textContent = crit.toLocaleString();
            document.getElementById('alerts-warning').textContent = warn.toLocaleString();
            document.getElementById('alerts-info').textContent = inf.toLocaleString();
            statTilesHours.alerts = hrs;

            var labels = (d.over_time || []).map(function(b) { return formatBucketTime(b.bucket, hrs); });
            var counts = (d.over_time || []).map(function(b) { return b.count; });
            createChart('alerts-trend-chart','line',labels,[{label:'Alerts',data:counts,borderColor:'#f85149',backgroundColor:'rgba(248,81,73,0.1)',fill:true,tension: 0}]);

            var typeLabels = (d.by_type || []).map(function(t) { return t.key || 'unknown'; });
            var typeCounts = (d.by_type || []).map(function(t) { return t.count; });
            var typeColors = ['#f85149','#d2992a','#58a6ff','#3fb950','#bc8cff','#8b949e'];
            createChart('alerts-type-chart','doughnut',typeLabels,[{data:typeCounts,backgroundColor:typeColors.slice(0,typeLabels.length),borderWidth:0}]);
        }, { page: 'alerts', host: 'alerts-charts-host', retry: loadAlertCharts, onFail: function() { blankStatTiles('alerts', hrs); } });
    }

    // ---- Traps ----
    function loadTraps(opts) {
        opts = opts || {};
        runFilterLoad('traps', function(signal) {
            return apiFetch(API_BASE + '/traps?' + buildTrapParams(100, firstPageQuery('traps', opts)), { signal: signal });
        }, function(result) {
            var traps = result.data || [];
            renderTrapsTable(traps, false);
            trapsOffset = traps.length;
            loadTrapCharts();
        }, { prev: opts.prev, state: opts.state, retry: function(p) { loadTraps({ prev: p }); } });
    }

    function buildTrapParams(limit, snap) {
        var parts = ['limit=' + limit];
        if (snap) {
            if (snap.hours && Number(snap.hours) !== 24) parts.push('hours=' + snap.hours);
            if (snap.severity) parts.push('severity=' + encodeURIComponent(snap.severity));
            if (snap.trap_type) parts.push('trap_type=' + encodeURIComponent(snap.trap_type));
            return parts.join('&');
        }
        var s = analyticsPages.traps && analyticsPages.traps.getState();
        var sev = document.getElementById('traps-filter-severity');
        var type = document.getElementById('traps-filter-type');
        if (s && s.hours && Number(s.hours) !== 24) parts.push('hours=' + s.hours);
        if (sev && sev.value) parts.push('severity=' + sev.value);
        if (type && type.value) parts.push('trap_type=' + encodeURIComponent(type.value));
        return parts.join('&');
    }

    function renderTrapsTable(traps, append) {
        var tbody = document.querySelector('#traps-table tbody');
        var html = traps.map(function(t) {
            // Source-IP cross-pivot (v0.10.215, bundle E2): traps page has
            // no search filter today, so the IP cell pivots to /admin/syslog
            // filtered by the same source instead — operators triaging a
            // trap usually want the surrounding syslog context anyway.
            var srcCell = t.source_ip
                ? AC.filterLink('syslog', { search: t.source_ip }, t.source_ip,
                    { title: 'Show syslog entries from ' + t.source_ip })
                : '';
            return '<tr>' +
                '<td>' + formatDate(t.timestamp) + '</td>' +
                '<td class="mono">' + srcCell + '</td>' +
                '<td>' + escapeHtml(t.trap_type) + '</td>' +
                '<td><span class="badge ' + escapeHtml(t.severity) + '">' + escapeHtml(t.severity).toUpperCase() + '</span></td>' +
                '<td>' + escapeHtml(t.message) + '</td>' +
            '</tr>';
        }).join('');
        if (append) tbody.innerHTML += html;
        else tbody.innerHTML = html || '<tr><td colspan="5" class="empty-state">No traps</td></tr>';
    }

    function loadMoreTraps() {
        // trapsOffset belongs to the rows on screen; while a filter reload is
        // running, appending from it would mix two filters' rows.
        // Exact key: the charts load ('filter-traps-charts') shares the prefix
        // but does not touch the rows, so it must not block Load more.
        if (AC.chartLoadBusy('filter-traps', true)) return;
        var from = trapsOffset; // advances only when the rows arrive
        runFilterLoad('traps', function(signal) {
            return apiFetch(API_BASE + '/traps?' + buildTrapParams(100, shownQuery.traps) + '&offset=' + from, { signal: signal });
        }, function(result) {
            if (!result.data || !result.data.length) return;
            renderTrapsTable(result.data, true);
            trapsOffset = from + result.data.length;
        }, { snap: shownQuery.traps, label: 'Loading more…', retry: loadMoreTraps });
    }

    function loadTrapCharts() {
        var s = analyticsPages.traps && analyticsPages.traps.getState();
        var hoursParam = (s && s.hours) ? ('?hours=' + s.hours) : '';
        var hrs = (s && s.hours) ? Number(s.hours) : 24;
        runFilterLoad('traps-charts', function(signal) {
            return apiFetch(API_BASE + '/traps/stats' + hoursParam, { signal: signal });
        }, function(result) {
            if (!result.data) return;
            var chartTitle = document.getElementById('traps-freq-title');
            if (chartTitle) chartTitle.textContent = 'Trap Frequency (' + analyticsRangeLabel(hrs) + ')';
            var d = result.data;
            document.getElementById('traps-total').textContent = (d.total || 0).toLocaleString();
            var crit = 0, warn = 0, inf = 0;
            (d.by_severity || []).forEach(function(s) {
                if (s.key === 'critical') crit += s.count;
                else if (s.key === 'warning') warn += s.count;
                else inf += s.count;
            });
            document.getElementById('traps-critical').textContent = crit.toLocaleString();
            document.getElementById('traps-warning').textContent = warn.toLocaleString();
            document.getElementById('traps-info').textContent = inf.toLocaleString();
            statTilesHours.traps = hrs;

            var labels = (d.over_time || []).map(function(b) { return formatBucketTime(b.bucket, hrs); });
            var counts = (d.over_time || []).map(function(b) { return b.count; });
            createChart('traps-freq-chart','bar',labels,[{label:'Traps',data:counts,backgroundColor:'#d2992a',borderRadius:3}]);

            var sevLabels = (d.by_severity || []).map(function(s) { return s.key || 'unknown'; });
            var sevCounts = (d.by_severity || []).map(function(s) { return s.count; });
            var sevColors = ['#f85149','#d2992a','#58a6ff','#3fb950','#8b949e'];
            createChart('traps-severity-chart','doughnut',sevLabels,[{data:sevCounts,backgroundColor:sevColors.slice(0,sevLabels.length),borderWidth:0}]);
        }, { page: 'traps', host: 'traps-charts-host', retry: loadTrapCharts, onFail: function() { blankStatTiles('traps', hrs); } });
    }

    // ---- Settings ----
    var TIMEZONE_LIST = [
        'Pacific/Midway', 'Pacific/Honolulu', 'America/Anchorage', 'America/Los_Angeles',
        'America/Phoenix', 'America/Denver', 'America/Chicago', 'America/New_York',
        'America/Halifax', 'America/St_Johns', 'America/Sao_Paulo', 'America/Argentina/Buenos_Aires',
        'Atlantic/South_Georgia', 'Atlantic/Azores', 'UTC',
        'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Helsinki',
        'Europe/Moscow', 'Asia/Dubai', 'Asia/Karachi', 'Asia/Kolkata',
        'Asia/Dhaka', 'Asia/Bangkok', 'Asia/Shanghai', 'Asia/Tokyo',
        'Australia/Sydney', 'Pacific/Auckland', 'Pacific/Fiji'
    ];

    function populateTimezoneSelect() {
        var sel = document.getElementById('display-timezone');
        if (!sel) return;
        var current = AC.getTimezone();
        sel.innerHTML = TIMEZONE_LIST.map(function(tz) {
            var label = tz.replace(/_/g, ' ');
            try {
                var now = new Date();
                var short = now.toLocaleString('en-US', { timeZone: tz, timeZoneName: 'short' }).split(', ').pop().split(' ').pop();
                label = tz.replace(/_/g, ' ') + ' (' + short + ')';
            } catch(e) {}
            return '<option value="' + tz + '"' + (tz === current ? ' selected' : '') + '>' + label + '</option>';
        }).join('');
        sel.addEventListener('change', function() {
            AC.setTimezone(sel.value);
        });
    }

    populateTimezoneSelect();


    // ---- Syslog retention (per severity) ---------------------------------
    // One place controls syslog duration. A default covers every severity;
    // typing a value into a severity uncouples it.
    //
    // The volume figures are ESTIMATES from database statistics, not counts:
    // counting 68M rows on every page load would risk the same 30s timeout this
    // feature exists to avoid. They are shown because the whole decision turns
    // on one severity typically being ~97% of the data — without them the page
    // is eight anonymous boxes.
    var SYSLOG_RETENTION_PREFIX = 'syslog_retention_days_';
    var SYSLOG_RETENTION_DEFAULT = 'syslog_retention_days_default';
    var SYSLOG_SUMMARY_RETENTION = 'syslog_summary_retention_days';

    function renderRetentionSettings(settings) {
        var host = document.getElementById('settings-retention');
        if (!host) return;

        AC.apiFetch(API_BASE + '/settings/syslog-retention').then(function (res) {
            var d = (res && res.data) || {};
            var sevs = d.severities || [];
            var stored = function (key) {
                var f = settings.find(function (x) { return x.key === key; });
                return f ? f.value : '';
            };

            function fmtRows(v) {
                if (!v.tracked) return '<span style="color:var(--fwmon-text-faint);">below what statistics track</span>';
                var r = v.est_rows, unit = '';
                if (r >= 1e6) { r = (r / 1e6).toFixed(1); unit = 'M'; }
                else if (r >= 1e3) { r = (r / 1e3).toFixed(0); unit = 'k'; }
                var mb = v.est_bytes / (1024 * 1024);
                var size = mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB';
                return '~' + r + unit + ' rows, ~' + size;
            }
            // Say what a severity ACTUALLY resolves to. Setting the default
            // legitimately ends an inherited keep-forever; that has to be
            // visible when it is chosen, not discovered when the data is gone.
            function fmtWindow(v) {
                var txt = v.forever ? 'kept forever'
                    : v.months ? v.months + (v.months === 1 ? ' month' : ' months')
                    : v.days + ' days';
                if (v.inherited) txt += ' <span style="color:var(--fwmon-text-faint);">(inherited)</span>';
                return txt;
            }
            // Ingest RATE, measured as rows arrive (not estimated from
            // statistics): the figure the footprint column cannot give. The
            // footprint says what a severity costs today; the rate says where
            // it is heading, which is what the operator needs when choosing a
            // window.
            var faint = '<span style="color:var(--fwmon-text-faint);">';
            function fmtIngest(v) {
                if (!v.rate_available) return faint + 'collecting &mdash; first figures after an hour</span>';
                return '~' + formatNum(v.rows_per_day) + ' rows, ~' + formatBytes(v.bytes_per_day);
            }
            function fmtProjected(v) {
                if (!v.rate_available) return faint + '&mdash;</span>';
                if (v.projected_forever) return 'grows without bound';
                return '~' + formatBytes(v.projected_bytes);
            }

            var rows = sevs.map(function (v) {
                return '<tr>' +
                    '<td style="white-space:nowrap;"><strong>' + v.severity + '</strong> ' + escapeHtml(v.name) + '</td>' +
                    '<td><input type="number" name="' + SYSLOG_RETENTION_PREFIX + v.severity +
                        '" value="' + escapeHtml(stored(SYSLOG_RETENTION_PREFIX + v.severity)) +
                        '" placeholder="inherit" min="0" max="3650" step="1" style="width:90px;"></td>' +
                    '<td style="font-size:0.85rem;">' + fmtWindow(v) + '</td>' +
                    '<td style="font-size:0.85rem;color:var(--fwmon-text-faint);">' + fmtRows(v) + '</td>' +
                    '<td style="font-size:0.85rem;white-space:nowrap;">' + fmtIngest(v) + '</td>' +
                    '<td style="font-size:0.85rem;white-space:nowrap;">' + fmtProjected(v) + '</td>' +
                    '</tr>';
            }).join('');

            var note = d.stats_available ? '' :
                '<p style="color:var(--fwmon-text-faint);font-size:0.82rem;">Volume statistics not yet collected for this table; figures will appear after the database next analyses it.</p>';

            // One plain verdict: the projected steady state against the volume
            // that has to hold it. Omitted when the volume is unknown (an
            // external database, or no server sample yet) rather than invented.
            var hoursTxt = d.rate_hours ? Math.max(1, Math.round(d.rate_hours)) : 0;
            var basis = hoursTxt ? 'Ingest figures are measured as rows arrive, over the last ' + hoursTxt + ' h' +
                (d.disk_width_measured ? '' : '; the on-disk cost per row is not yet measured, so projections use the received size') + '.' : '';
            var verdict = '';
            if (hoursTxt && d.volume_known && d.volume_total_bytes > 0) {
                var other = Math.max(0, (d.database_bytes || 0) - (d.current_syslog_bytes || 0));
                var projected = (d.projected_syslog_bytes || 0) + other;
                var pct = projected / d.volume_total_bytes * 100;
                var fits = projected <= d.volume_total_bytes;
                verdict = '<p style="font-size:0.85rem;margin-top:8px;">' +
                    '<strong>Projected steady state:</strong> ~' + formatBytes(projected) +
                    ' (syslog ~' + formatBytes(d.projected_syslog_bytes || 0) + ' at these windows + ~' + formatBytes(other) + ' other data)' +
                    ' on a ' + formatBytes(d.volume_total_bytes) + ' volume' +
                    (d.volume_total_derived ? ' <span style="color:var(--fwmon-text-faint);">(volume size derived)</span>' : '') +
                    ' &mdash; ' +
                    (fits ? '<span style="color:var(--fwmon-sig-ok);">fits at ~' + Math.round(pct) + ' %</span>' :
                            '<span style="color:var(--fwmon-sig-error);">exceeds the volume by ~' + formatBytes(projected - d.volume_total_bytes) + '</span>') +
                    '.' +
                    (d.projected_forever ? ' ' + faint + 'Severities kept forever grow without bound and are not included.</span>' : '') +
                    '</p>';
            }
            var basisHtml = basis ? '<p style="color:var(--fwmon-text-faint);font-size:0.82rem;margin-top:6px;">' + basis + '</p>' : '';

            host.innerHTML =
                '<div class="form-group" style="max-width:320px;">' +
                    '<label for="' + SYSLOG_RETENTION_DEFAULT + '">Default for all severities (days)</label>' +
                    '<input type="number" id="' + SYSLOG_RETENTION_DEFAULT + '" name="' + SYSLOG_RETENTION_DEFAULT +
                        '" value="' + escapeHtml(stored(SYSLOG_RETENTION_DEFAULT)) +
                        '" placeholder="' + (d.default_set ? '' : 'not set') + '" min="0" max="3650" step="1">' +
                    // Deliberately NOT a number when unset. With no explicit
                    // default each severity falls back to the server's
                    // configured retention, which differs BY severity and is
                    // keep-forever for the low ones — so any single placeholder
                    // would be a lie on this page of all pages. The Effective
                    // column carries the per-severity truth.
                    '<div class="field-hint">Applies to every severity left blank below. 0 keeps everything forever.' +
                    (d.default_set ? '' : ' With no default set, each severity falls back to the server&rsquo;s configured retention &mdash; see Effective.') +
                    '</div>' +
                '</div>' + note +
                '<table class="data-table" style="margin-top:10px;"><thead><tr>' +
                    '<th>Severity</th><th>Keep (days)</th><th>Effective</th><th>Estimated volume</th>' +
                    '<th>Ingest / day</th><th>Projected at this window</th>' +
                '</tr></thead><tbody>' + rows + '</tbody></table>' +
                verdict + basisHtml +
                '<div class="form-group" style="max-width:320px;margin-top:18px;">' +
                    '<label for="' + SYSLOG_SUMMARY_RETENTION + '">Keep summaries (days)</label>' +
                    '<input type="number" id="' + SYSLOG_SUMMARY_RETENTION + '" name="' + SYSLOG_SUMMARY_RETENTION +
                        '" value="' + escapeHtml(stored(SYSLOG_SUMMARY_RETENTION)) +
                        '" placeholder="365" min="0" max="3650" step="1">' +
                    // Summaries are created FROM rows already past their raw
                    // window, so a summary window shorter than that window
                    // deletes them the moment they are written. That is the
                    // defect this setting exists to fix; the hint says so
                    // rather than the validator silently rejecting a value an
                    // operator may legitimately want.
                    '<div class="field-hint">Aggregated hourly and daily counts outlive the raw messages they came from, ' +
                    'so the long-range Syslog view keeps working after the raw rows age out. Blank uses 365 days; 0 keeps them forever. ' +
                    'Setting this shorter than a severity&rsquo;s window above will delete summaries as fast as they are written.' +
                    '</div>' +
                '</div>';

            if (window.FwmonSettingsUI && FwmonSettingsUI.snapshotBaseline) {
                FwmonSettingsUI.snapshotBaseline();
            }
        }).catch(function (e) {
            fwmonLog.warn('[Settings] retention load failed', e);
            host.innerHTML = '<p style="color:var(--fwmon-text-faint);">Retention settings unavailable.</p>';
        });
    }

    // ---- Data retention (operator-tunable knobs) -------------------------
    // One numbered input per retention knob. Each knob is a system_settings
    // key read through over its RETENTION_* environment variable: a stored
    // value wins, otherwise the environment, otherwise the built-in default.
    // The badge says where each field's value comes from; leaving a field
    // blank means "inherit" and posts a blank to clear any stored override.
    function renderDataRetentionSettings() {
        var host = document.getElementById('settings-data-retention');
        if (!host) return;

        AC.apiFetch(API_BASE + '/settings/retention').then(function (res) {
            var fields = (res && res.data && res.data.fields) || [];
            var BADGE = { ui: ['info', 'set here'], env: ['online', 'environment'], 'default': ['', 'default'] };

            var rows = fields.map(function (f, i) {
                var b = BADGE[f.source] || BADGE['default'];
                var badge = '<span class="badge ' + b[0] + '">' + b[1] + '</span>';
                return '<div class="setting-item" style="max-width:540px;">' +
                    '<label for="' + f.key + '">' + (i + 1) + '. ' + escapeHtml(f.label) +
                        ' <code>' + escapeHtml(f.env_key) + '</code> ' + badge + '</label>' +
                    '<input type="number" name="' + f.key + '" value="' + escapeHtml(f.stored) +
                        '" placeholder="inherit (' + escapeHtml(f.env_value) + ')" min="' + f.min +
                        '" max="' + f.max + '" step="1">' +
                    '<div class="field-hint">' + escapeHtml(f.hint) +
                        ' Blank = inherit (environment: ' + escapeHtml(f.env_value) + ' ' + f.unit +
                        '). In effect: ' + escapeHtml(f.value) + ' ' + f.unit + '.</div>' +
                    '</div>';
            }).join('');

            host.innerHTML = rows ||
                '<p style="color:var(--fwmon-text-faint);">No retention knobs available.</p>';

            if (window.FwmonSettingsUI && FwmonSettingsUI.snapshotBaseline) {
                FwmonSettingsUI.snapshotBaseline();
            }
        }).catch(function (e) {
            fwmonLog.warn('[Settings] data-retention load failed', e);
            host.innerHTML = '<p style="color:var(--fwmon-text-faint);">Data retention settings unavailable.</p>';
        });
    }

    // ---- Raw archive status (archive plan PR 8) ---------------------------
    // GET /archive/status (admin-only): the sync's progress (backlog, rate,
    // time left, the chunk being worked, recently verified chunks), why a
    // chunk waits, the gate overrides, the chunks waiting for a retry or
    // parked in needs_attention (each parked one with a Reset,
    // re-authenticated like the purge), per stream the archived totals and
    // month folders, the worker's last failures. admin-archive-status.js
    // renders it and keeps it current while the card is on screen. Read-only
    // otherwise: the archive is configured in the Raw Archive Settings card
    // below it (admin-archive-settings.js, A-10), with the ARCHIVE_* env as
    // defaults.
    function loadArchiveStatus() {
        var host = document.getElementById('settings-archive');
        if (!host || !window.FwmonArchiveStatus) return Promise.resolve();
        return apiFetch(API_BASE + '/archive/status').then(function (res) {
            FwmonArchiveStatus.render(host, (res && res.data) || {});
        });
    }

    function renderArchiveStatus() {
        var host = document.getElementById('settings-archive');
        if (!host) return;
        AC.whenMe().then(function (me) {
            if (!me || me.role !== 'admin') return null;
            if (window.FwmonArchiveStatus) {
                FwmonArchiveStatus.watch(host, function () {
                    loadArchiveStatus().catch(function (e) { fwmonLog.warn('[Settings] archive status refresh failed', e); });
                });
            }
            return loadArchiveStatus();
        }).catch(function (e) {
            fwmonLog.warn('[Settings] archive status load failed', e);
            host.innerHTML = '<p style="color:var(--fwmon-text-faint);">Archive status unavailable.</p>';
        });
    }

    // Reset a parked chunk: a reason plus the caller's password (and 2FA
    // code when enrolled), the same step-up as the purge and the override.
    function resetArchiveChunk(id) {
        var me = AC.sessionMe;
        var totpOn = me ? !!me.totp_enabled : null;
        var fields = [
            { name: 'reason', label: 'Reason (recorded in the audit log)', type: 'text', maxLength: 500, required: true },
            { name: 'password', label: 'Current password', type: 'password', autocomplete: 'current-password', required: true }
        ];
        if (totpOn !== false) {
            fields.push({ name: 'totp_code', label: totpOn ? 'Authenticator code' : 'Authenticator code (if 2FA is on)',
                type: 'text', autocomplete: 'one-time-code', inputmode: 'numeric', maxLength: 32, required: !!totpOn });
        }
        AC.promptFields('Put chunk ' + id + ' back in the queue? The worker exports, uploads and verifies it again on its next pass; ' +
            'each attempt writes another Object Lock-retained copy. Fix the cause first (the chunk’s error says what differed).', {
            title: 'Reset archive chunk', confirmLabel: 'Reset chunk', fields: fields
        }).then(function (v) {
            if (!v) return null;
            return apiFetch(API_BASE + '/archive/chunks/' + id + '/reset', {
                method: 'POST',
                body: JSON.stringify({ reason: v.reason.trim(), password: v.password, totp_code: (v.totp_code || '').trim() })
            }).then(function () {
                AC.showSuccess('Chunk ' + id + ' is pending again');
                renderArchiveStatus();
            });
        }).catch(function (e) {
            AC.showError('Reset failed: ' + ((e && e.message) || e));
        });
    }

    // Re-engaging a released gate only restores the safe state: no step-up.
    function reengageArchiveGate(stream) {
        apiFetch(API_BASE + '/archive/override', {
            method: 'POST', body: JSON.stringify({ stream: stream, hours: 0, reason: 're-engaged from the Retention page' })
        }).then(function () {
            AC.showSuccess('Retention gate of ' + stream + ' re-engaged');
            renderArchiveStatus();
        }).catch(function (e) {
            AC.showError('Re-engage failed: ' + ((e && e.message) || e));
        });
    }

    function loadSettings() {
        apiFetch(API_BASE + '/settings').then(function(result) {
            if (!result) return;
            var settings = result.data || [];

            // Load timezone from DB and sync to localStorage
            var tzSetting = settings.find(function(s) { return s.key === 'display_timezone'; });
            if (tzSetting && tzSetting.value) {
                AC.setTimezone(tzSetting.value);
                var tzSel = document.getElementById('display-timezone');
                if (tzSel) tzSel.value = tzSetting.value;
            }

            var dashRefresh = settings.find(function(s) { return s.key === 'dashboard_health_refresh_seconds'; });
            var dashRefreshInput = document.getElementById('dashboard_health_refresh_seconds');
            if (dashRefreshInput) dashRefreshInput.value = (dashRefresh && dashRefresh.value) ? dashRefresh.value : '';

            var alertSettings = settings.filter(function(s) { return s.category === 'alerts'; });
            var notifSettings = settings.filter(function(s) { return s.category === 'notifications'; });
            var savedReportVals = {};
            settings.filter(function(s) { return s.category === 'reports'; }).forEach(function(s) { savedReportVals[s.key] = s.value; });

            // v0.11.87: global alert thresholds moved to the dedicated Alerting
            // page (FwmonAlerting). The div is gone from Settings; guard so this
            // legacy render no-ops if the element is absent.
            var elSettingsAlerts = document.getElementById('settings-alerts');
            if (elSettingsAlerts) elSettingsAlerts.innerHTML = [
                { key: 'cpu_threshold', label: 'CPU Threshold (%)', value: 80, type: 'number' },
                { key: 'memory_threshold', label: 'Memory Threshold (%)', value: 80, type: 'number' },
                { key: 'disk_threshold', label: 'Disk Threshold (%)', value: 90, type: 'number' },
                { key: 'session_threshold', label: 'Session Threshold', value: 100000, type: 'number' }
            ].map(function(s) {
                var found = alertSettings.find(function(x) { return x.key === s.key; });
                return '<div class="setting-item"><label>' + s.label + '</label>' +
                    '<input type="' + s.type + '" name="' + s.key + '" value="' + escapeHtml(found ? found.value : String(s.value)) + '"></div>';
            }).join('');

            document.getElementById('settings-notifications').innerHTML = [
                { key: 'email_enabled', label: 'Enable Email', type: 'checkbox' },
                { key: 'slack_webhook', label: 'Slack Webhook URL', type: 'text' },
                { key: 'discord_webhook', label: 'Discord Webhook URL', type: 'text' },
                { key: 'webhook_url', label: 'Generic Webhook URL', type: 'text' },
                { key: 'webhook_secret', label: 'Webhook Signing Secret (HMAC-SHA256, optional)', type: 'password' },
                { key: 'pagerduty_routing_key', label: 'PagerDuty Routing Key (Events API v2)', type: 'password' },
                { key: 'opsgenie_api_key', label: 'Opsgenie API Key', type: 'password' },
                { key: 'teams_webhook', label: 'Microsoft Teams Webhook URL', type: 'text' }
            ].map(function(s) {
                var found = notifSettings.find(function(x) { return x.key === s.key; });
                var savedVal = found ? found.value : '';
                if (s.type === 'checkbox') {
                    var checked = savedVal === 'true' ? 'checked' : '';
                    return '<div class="toggle-row"><label>' + s.label + '</label><input type="checkbox" name="' + s.key + '" ' + checked + '></div>';
                }
                return '<div class="setting-item"><label>' + s.label + '</label><input type="' + (s.type === 'password' ? 'password' : 'text') + '" name="' + s.key + '" value="' + escapeHtml(savedVal) + '" autocomplete="one-time-code"></div>';
            }).join('');

            document.getElementById('settings-smtp').innerHTML = [
                { key: 'smtp_host', label: 'SMTP Host', type: 'text', placeholder: 'smtp.example.com' },
                { key: 'smtp_port', label: 'SMTP Port', type: 'number', placeholder: '587' },
                { key: 'smtp_username', label: 'SMTP Username', type: 'text', placeholder: 'user@example.com' },
                { key: 'smtp_password', label: 'SMTP Password', type: 'password', placeholder: '' },
                { key: 'smtp_from', label: 'From Address', type: 'text', placeholder: 'alerts@example.com' },
                { key: 'smtp_to', label: 'To Address', type: 'text', placeholder: 'admin@example.com' }
            ].map(function(s) {
                var found = notifSettings.find(function(x) { return x.key === s.key; });
                var savedVal = found ? found.value : '';
                return '<div class="setting-item"><label>' + s.label + '</label><input type="' + s.type + '" name="' + s.key + '" value="' + escapeHtml(savedVal) + '" placeholder="' + (s.placeholder || '') + '"></div>';
            }).join('');

            // Report scheduling settings
            var reportTimeOptions = '';
            for (var h = 0; h < 24; h++) {
                for (var m = 0; m < 60; m += 30) {
                    var t = ('0'+h).slice(-2) + ':' + ('0'+m).slice(-2);
                    var sel = savedReportVals && savedReportVals['report_daily_time'] === t ? ' selected' : '';
                    reportTimeOptions += '<option value="' + t + '"' + sel + '>' + t + '</option>';
                }
            }
            var reportDayOptions = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'].map(function(d) {
                var sel = savedReportVals && savedReportVals['report_weekly_day'] === d.toLowerCase() ? ' selected' : '';
                return '<option value="' + d.toLowerCase() + '"' + sel + '>' + d + '</option>';
            }).join('');
            document.getElementById('settings-reports').innerHTML = [
                { key: 'report_daily_enabled', label: 'Enable Daily Report', type: 'checkbox' },
                { key: 'report_weekly_enabled', label: 'Enable Weekly Report', type: 'checkbox' },
                { key: 'report_recipients', label: 'Report Recipients (emails)', type: 'text', placeholder: 'admin@example.com' },
                { key: 'report_timezone', label: 'Report Timezone', type: 'text', placeholder: 'America/New_York' }
            ].map(function(s) {
                var found = settings.find(function(x) { return x.key === s.key; });
                var savedVal = found ? found.value : '';
                if (s.type === 'checkbox') {
                    var checked = savedVal === 'true' ? 'checked' : '';
                    return '<div class="toggle-row"><label>' + s.label + '</label><input type="checkbox" name="' + s.key + '" ' + checked + '></div>';
                }
                return '<div class="setting-item"><label>' + s.label + '</label><input type="text" name="' + s.key + '" value="' + escapeHtml(savedVal) + '" placeholder="' + (s.placeholder || '') + '"></div>';
            }).join('') +
            '<div class="setting-item"><label>Daily Report Time (HH:MM)</label><select name="report_daily_time" class="report-time-select">' + reportTimeOptions + '</select></div>' +
            '<div class="setting-item"><label>Weekly Report Day</label><select name="report_weekly_day" class="report-day-select"><option value="">-- Select --</option>' + reportDayOptions + '</select></div>' +
            (function() {
                // Email report theme (v0.11.118): always an explicit value so
                // a saved choice never round-trips as blank.
                var saved = (savedReportVals && savedReportVals['report_email_theme']) || 'light';
                return '<div class="setting-item"><label>Email Report Theme</label><select name="report_email_theme">' +
                    '<option value="light"' + (saved !== 'dark' ? ' selected' : '') + '>Light</option>' +
                    '<option value="dark"' + (saved === 'dark' ? ' selected' : '') + '>Dark</option>' +
                    '</select></div>';
            })();

            // Spike detection settings — moved to the Alerting page (v0.11.87);
            // guard so this legacy render no-ops if the element is absent.
            var elSettingsSpike = document.getElementById('settings-spike');
            if (elSettingsSpike) elSettingsSpike.innerHTML = [
                { key: 'spike_alert_enabled', label: 'Enable Spike Alerts', type: 'checkbox' },
                { key: 'spike_stddev_threshold', label: 'Standard Deviation Threshold (1.0-10.0)', type: 'number', value: '3.0', min: '1', max: '10', step: '0.1' },
                { key: 'spike_min_duration_minutes', label: 'Minimum Sustained Duration (minutes)', type: 'number', value: '15', min: '1', max: '1440', step: '1' }
            ].map(function(s) {
                var found = settings.find(function(x) { return x.key === s.key; });
                var savedVal = found ? found.value : (s.value || '');
                if (s.type === 'checkbox') {
                    return '<div class="toggle-row"><label>' + s.label + '</label><input type="checkbox" name="' + s.key + '" ' + (savedVal === 'true' ? 'checked' : '') + '></div>';
                }
                return '<div class="setting-item"><label>' + s.label + '</label><input type="number" name="' + s.key + '" value="' + escapeHtml(savedVal) + '" step="' + s.step + '" min="' + s.min + '" max="' + s.max + '"></div>';
            }).join('');

            // sFlow detection thresholds. Blank input = use the built-in/env
            // default (shown as the placeholder); a value overrides it live.
            renderRetentionSettings(settings);
            renderDataRetentionSettings();
            renderArchiveStatus();
            if (window.FwmonArchiveSettings) FwmonArchiveSettings.render({ onSaved: renderArchiveStatus });

            document.getElementById('settings-detection').innerHTML = [
                { key: 'detect_port_scan_ports', label: 'Port scan — distinct dst ports', def: '100', step: '1' },
                { key: 'detect_super_spreader_hosts', label: 'Super-spreader — distinct dst hosts', def: '100', step: '1' },
                { key: 'detect_data_exfil_bytes', label: 'Data exfil — outbound bytes (1073741824 = 1 GiB)', def: '1073741824', step: '1' },
                { key: 'detect_beacon_min_samples', label: 'C2 beacon — min flows', def: '8', step: '1' },
                { key: 'detect_beacon_max_avg_bytes', label: 'C2 beacon — max avg bytes', def: '1500', step: '1' },
                { key: 'detect_beacon_max_cv', label: 'C2 beacon — max interval CV (0-5)', def: '0.35', step: '0.01' },
                { key: 'detect_capacity_threshold', label: 'Capacity — utilisation fraction (0-1)', def: '0.80', step: '0.01' },
                { key: 'detect_ddos_bps', label: 'DDoS — bits/s per victim (peak minute)', def: '1000000000', step: '1' },
                { key: 'detect_ddos_pps', label: 'DDoS — packets/s per victim', def: '20000', step: '1' },
                { key: 'detect_ddos_fps', label: 'DDoS — flows/s per victim (NetFlow only)', def: '3500', step: '1' },
                { key: 'detect_ddos_prefix_bps', label: 'DDoS prefix — bits/s per /24 (blank = per-host)', def: 'per-host', step: '1' },
                { key: 'detect_ddos_prefix_pps', label: 'DDoS prefix — packets/s per /24', def: 'per-host', step: '1' },
                { key: 'detect_ddos_prefix_fps', label: 'DDoS prefix — flows/s per /24', def: 'per-host', step: '1' },
                { key: 'detect_samprate_min_rows', label: 'Sampling-rate guard — min rows per rate', def: '3', step: '1' },
                { key: 'detect_ddos_volumetric_enabled', label: 'DDoS volumetric — enabled (1/0)', def: '1', step: '1' },
                { key: 'detect_ddos_prefix_enabled', label: 'DDoS prefix — enabled (1/0)', def: '1', step: '1' },
                { key: 'detect_sampling_rate_change_enabled', label: 'Sampling-rate guard — enabled (1/0)', def: '1', step: '1' },
                // Tranche 4 Phase 2 — deny detectors (FortiGate syslog action="deny").
                { key: 'detect_deny_storm_min_denies', label: 'Deny storm — external (WAN) denies/15m', def: '300', step: '1' },
                { key: 'detect_deny_storm_min_denies_internal', label: 'Deny storm — internal (LAN) denies/15m', def: '100', step: '1' },
                { key: 'detect_deny_storm_victim_min_sources', label: 'Deny storm victim — distinct sources', def: '200', step: '1' },
                { key: 'detect_deny_storm_victim_min_denies', label: 'Deny storm victim — raw denies (OR)', def: '2000', step: '1' },
                { key: 'detect_denied_then_allowed_min', label: 'Denied-then-allowed — prior denies', def: '2', step: '1' },
                { key: 'detect_deny_storm_enabled', label: 'Deny storm — enabled (1/0)', def: '1', step: '1' },
                { key: 'detect_deny_storm_victim_enabled', label: 'Deny storm victim — enabled (1/0)', def: '1', step: '1' },
                { key: 'detect_denied_then_allowed_enabled', label: 'Denied-then-allowed — enabled (1/0)', def: '1', step: '1' },
                { key: 'detect_deny_policy_pattern', label: 'Deny — block-policy name glob (e.g. IP_BLOCK*)', def: 'IP_BLOCK*', type: 'text' }
            ].map(function(s) {
                var found = settings.find(function(x) { return x.key === s.key; });
                var savedVal = found ? found.value : '';
                if (s.type === 'text') {
                    return '<div class="setting-item"><label>' + s.label + '</label>' +
                        '<input type="text" name="' + s.key + '" value="' + escapeHtml(savedVal) +
                        '" placeholder="default ' + s.def + '" maxlength="128"></div>';
                }
                return '<div class="setting-item"><label>' + s.label + '</label>' +
                    '<input type="number" name="' + s.key + '" value="' + escapeHtml(savedVal) +
                    '" placeholder="default ' + s.def + '" step="' + s.step + '" min="0"></div>';
            }).join('');

            renderFlowClassification(settings);

            return apiFetch(API_BASE + '/display-settings');
        }).then(function(displayResult) {
            if (displayResult && displayResult.data) {
                var ds = displayResult.data;
                document.querySelectorAll('#display-settings input[type="checkbox"]').forEach(function(cb) {
                    cb.checked = ds[cb.name] !== 'false';
                });
                var refreshInput = document.querySelector('#display-settings input[name="public_refresh_interval"]');
                if (refreshInput && ds['public_refresh_interval']) refreshInput.value = ds['public_refresh_interval'];
            }
        }).catch(function(e) {
            console.error('Failed to load settings:', e);
        }).finally(function() {
            // v0.11.14: the just-rendered values become the clean baseline
            // for the sticky save bar (also on partial failure — an empty
            // baseline means nothing counts dirty, which is the safe state).
            if (window.FwmonSettingsUI) FwmonSettingsUI.snapshotBaseline();
        });

    }

    // ---- Device Modal ----
    // Show "leave blank to keep current" hints next to secret fields only when
    // editing (on a new device there is nothing to keep).
    function toggleSecretHints(isEdit) {
        ['community-note', 'ssh-password-note', 'v3-auth-note', 'v3-priv-note',
         'api-token-note', 'api-key-note', 'api-secret-note'].forEach(function(noteId) {
            var el = document.getElementById(noteId);
            if (el) el.style.display = isEdit ? '' : 'none';
        });
        // The reveal (eye) buttons only make sense when editing an existing
        // device — there is no stored secret to reveal on create.
        document.querySelectorAll('#device-form .reveal-secret-btn').forEach(function(btn) {
            btn.style.display = isEdit ? '' : 'none';
        });
    }

    // revealSecretCtx holds which field/input the pending reveal targets.
    var revealSecretCtx = { field: '', targetId: '' };
    // apiTokenRevealed: the API credential fields hold a revealed (unchanged)
    // value — omit api_token on save unless the operator edits it. Reset on
    // modal open/close and cleared by any edit to the API fields.
    var apiTokenRevealed = false;

    function openRevealSecret(field, targetId) {
        var deviceId = document.getElementById('device-id').value;
        if (!deviceId) return; // create mode — nothing stored yet
        revealSecretCtx = { field: field, targetId: targetId };
        var pw = document.getElementById('reveal-secret-password');
        var totp = document.getElementById('reveal-secret-totp');
        var err = document.getElementById('reveal-secret-error');
        if (pw) pw.value = '';
        if (totp) totp.value = '';
        if (err) { err.style.display = 'none'; err.textContent = ''; }
        AC.openModal('reveal-secret-modal');
    }

    function submitRevealSecret() {
        var deviceId = document.getElementById('device-id').value;
        var pw = document.getElementById('reveal-secret-password').value;
        var totp = document.getElementById('reveal-secret-totp').value;
        var err = document.getElementById('reveal-secret-error');
        var showErr = function(msg) { if (err) { err.textContent = msg; err.style.display = ''; } };
        if (!deviceId || !revealSecretCtx.field) return;
        if (!pw) { showErr('Enter your password.'); return; }
        apiFetch(API_BASE + '/devices/' + deviceId + '/reveal-secret', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pw, totp_code: totp.trim(), field: revealSecretCtx.field })
        }).then(function(resp) {
            var secret = resp && resp.data ? resp.data.secret : '';
            var vendor = document.getElementById('device-vendor').value;
            if (revealSecretCtx.field === 'api_token' && vendor === 'opnsense') {
                // The OPNsense credential is stored as "key:secret" — split it back
                // into the two inputs so the operator sees both parts.
                var sep = secret.indexOf(':');
                var keyEl = document.getElementById('device-api-key');
                var secEl = document.getElementById('device-api-secret');
                var keyPart = sep >= 0 ? secret.slice(0, sep) : secret;
                var secPart = sep >= 0 ? secret.slice(sep + 1) : '';
                if (keyEl) { keyEl.type = 'text'; keyEl.value = keyPart; }
                if (secEl) { secEl.type = 'text'; secEl.value = secPart; }
            } else {
                var input = document.getElementById(revealSecretCtx.targetId);
                if (input) {
                    input.type = 'text';       // show it
                    input.value = secret;      // populate the (blank) field with the real value
                }
            }
            // Mark the API credential as revealed-but-untouched: on save it is
            // kept as-is (omitted) unless the operator edits a field — so a
            // revealed OPNsense "key:secret" (or a legacy colon-less token) never
            // trips the "need both key and secret" guard on an unrelated save.
            if (revealSecretCtx.field === 'api_token') apiTokenRevealed = true;
            AC.closeModal('reveal-secret-modal');
            AC.showSuccess('Value revealed — it will be re-saved unchanged unless you edit it.');
        }).catch(function(e) {
            showErr(e && e.message ? e.message : 'Could not reveal value.');
        });
    }

    // resetSecretFields clears the device secret inputs and restores their
    // masked input type, so a value revealed via the eye icon never lingers in
    // the DOM (or as a shoulder-surfable text field) after the modal is reopened
    // or closed. device-community is a text field by design; the rest are
    // password-typed.
    function resetSecretFields() {
        apiTokenRevealed = false;
        [['device-community', 'text'], ['device-v3-auth-pass', 'password'],
         ['device-v3-priv-pass', 'password'], ['device-ssh-password', 'password'],
         ['device-api-token', 'password'], ['device-api-key', 'password'],
         ['device-api-secret', 'password']].forEach(function(pair) {
            var el = document.getElementById(pair[0]);
            if (el) { el.value = ''; el.type = pair[1]; }
        });
    }

    function showDeviceModal(id) {
        AC.openModal('device-modal');
        resetSecretFields();
        document.getElementById('device-modal-title').textContent = id ? 'Edit Device' : 'Add Device';
        populateProbeSelect('device-probe');
        populateSiteSelect('device-site');

        // Secret fields are blank on edit; a "leave blank to keep current" hint is
        // shown only when editing. Entering a value is the only way to change a
        // secret — see the device-form submit handler.
        toggleSecretHints(!!id);
        if (id) {
            var d = currentDevices.find(function(d) { return d.id === id; });
            document.getElementById('device-id').value = d.id;
            // Read-only server-minted UUID (the API ignores it on PUT).
            document.getElementById('device-uuid').textContent = d.uuid || '—';
            document.getElementById('device-uuid-group').style.display = '';
            document.getElementById('device-name').value = d.name;
            document.getElementById('device-ip').value = d.ip_address;
            document.getElementById('device-snmp-port').value = d.snmp_port || 161;
            document.getElementById('device-snmp-version').value = d.snmp_version || '2c';
            document.getElementById('device-community').value = ''; // blank on edit — leave blank to keep current
            document.getElementById('device-v3-username').value = d.snmpv3_username || '';
            document.getElementById('device-v3-auth-type').value = d.snmpv3_auth_type || '';
            document.getElementById('device-v3-auth-pass').value = '';
            document.getElementById('device-v3-priv-type').value = d.snmpv3_priv_type || '';
            document.getElementById('device-v3-priv-pass').value = '';
            document.getElementById('device-vendor').value = d.vendor || 'generic';
            document.getElementById('device-probe').value = d.probe_id || '';
            document.getElementById('device-site').value = d.site_id || '';
            document.getElementById('device-location').value = d.location || '';
            document.getElementById('device-description').value = d.description || '';
            // 0 is the server's "auto-detect" and must survive an edit; a value this
            // list does not offer gets its own option so saving cannot send null.
            var wanSel = document.getElementById('device-wan-speed');
            var wanVal = String(d.wan_speed_mbps ?? 1000);
            if (!Array.prototype.some.call(wanSel.options, function (o) { return o.value === wanVal; })) {
                var wanOpt = document.createElement('option');
                wanOpt.value = wanVal;
                wanOpt.textContent = wanVal + ' Mbps';
                wanSel.appendChild(wanOpt);
            }
            wanSel.value = wanVal;
            document.getElementById('device-enabled').checked = d.enabled !== false;
            document.getElementById('device-public-visible').checked = d.public_visible !== false;
            document.getElementById('device-ssh-username').value = d.ssh_username || '';
            document.getElementById('device-ssh-password').value = '';
            document.getElementById('device-ssh-port').value = d.ssh_port || 22;
            document.getElementById('device-ssh-poll-interval').value = d.ssh_poll_interval || 900;
            document.getElementById('device-ssh-poll-enabled').checked = d.ssh_poll_enabled === true;
            // REST-API credentials: token/key/secret stay blank on edit (masked);
            // port + TLS flag are non-secret and populated from the device.
            document.getElementById('device-api-port').value = d.api_port || 443;
            document.getElementById('device-api-insecure-tls').checked = d.api_insecure_tls === true;
        } else {
            document.getElementById('device-form').reset();
            document.getElementById('device-id').value = '';
            document.getElementById('device-uuid').textContent = '';
            document.getElementById('device-uuid-group').style.display = 'none';
            document.getElementById('device-snmp-port').value = '161';
            document.getElementById('device-snmp-version').value = '2c';
            document.getElementById('device-community').value = 'public';
            document.getElementById('device-wan-speed').value = '1000';
            document.getElementById('device-ssh-port').value = '22';
            document.getElementById('device-ssh-poll-interval').value = '900';
            document.getElementById('device-api-port').value = '443';
            document.getElementById('device-api-insecure-tls').checked = false;
        }
        toggleV3Fields();
        toggleApiFields();
    }

    function closeDeviceModal() { resetSecretFields(); AC.closeModal('device-modal'); }

    function toggleV3Fields() {
        var ver = document.getElementById('device-snmp-version').value;
        document.getElementById('snmpv3-fields').style.display = ver === '3' ? 'block' : 'none';
        document.getElementById('community-group').style.display = ver === '3' ? 'none' : 'block';
    }

    // Listen for SNMP version change
    var snmpVersionEl = document.getElementById('device-snmp-version');
    if (snmpVersionEl) {
        snmpVersionEl.addEventListener('change', toggleV3Fields);
    }

    // toggleApiFields shows the vendor-appropriate REST-API credential inputs.
    // The transport is vendor-specific: FortiGate authenticates with a single
    // Bearer token; OPNsense uses an API key + secret (HTTP basic). Vendors
    // without a config-automation driver hide the whole section.
    function toggleApiFields() {
        var vendor = (document.getElementById('device-vendor').value || 'generic');
        var section = document.getElementById('api-fields');
        var fg = document.getElementById('api-fortigate-group');
        var opn = document.getElementById('api-opnsense-group');
        var hint = document.getElementById('api-hint');
        var supported = vendor === 'fortigate' || vendor === 'opnsense';
        if (section) section.style.display = supported ? '' : 'none';
        if (fg) fg.style.display = vendor === 'fortigate' ? '' : 'none';
        if (opn) opn.style.display = vendor === 'opnsense' ? '' : 'none';
        if (hint) {
            if (vendor === 'fortigate') {
                hint.textContent = 'FortiGate: System → Administrators → Create New → REST API Admin. Paste the generated token; scope its trusthost to the collector.';
            } else if (vendor === 'opnsense') {
                hint.textContent = 'OPNsense: System → Access → Users → edit a user → add an API key. Paste the key and secret it generates.';
            }
        }
    }

    var vendorEl = document.getElementById('device-vendor');
    if (vendorEl) {
        vendorEl.addEventListener('change', toggleApiFields);
    }
    // Any edit to an API credential field means the revealed value was changed,
    // so it must be persisted (clears the revealed-but-untouched flag).
    ['device-api-token', 'device-api-key', 'device-api-secret'].forEach(function (fid) {
        var el = document.getElementById(fid);
        if (el) el.addEventListener('input', function () { apiTokenRevealed = false; });
    });

    function testDeviceConnection(el) {
        var ip = document.getElementById('device-ip').value;
        var port = document.getElementById('device-snmp-port').value || 161;
        var community = document.getElementById('device-community').value || 'public';
        var version = document.getElementById('device-snmp-version').value || '2c';
        if (!ip) { alert('Please enter an IP address first'); return; }

        var btn = el;
        var orig = btn.textContent;
        btn.textContent = 'Testing...';
        btn.disabled = true;

        var testData = { ip_address: ip, snmp_port: parseInt(port), snmp_community: community, snmp_version: version,
            vendor: document.getElementById('device-vendor').value || 'generic' };
        var probeVal = document.getElementById('device-probe').value;
        if (probeVal) testData.probe_id = parseInt(probeVal);
        if (version === '3') {
            testData.snmpv3_username = document.getElementById('device-v3-username').value;
            testData.snmpv3_auth_type = document.getElementById('device-v3-auth-type').value;
            testData.snmpv3_auth_pass = document.getElementById('device-v3-auth-pass').value;
            testData.snmpv3_priv_type = document.getElementById('device-v3-priv-type').value;
            testData.snmpv3_priv_pass = document.getElementById('device-v3-priv-pass').value;
        }

        apiFetch(API_BASE + '/devices/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(testData)
        }).then(function(result) {
            if (result && result.data && result.data.probe_managed) {
                alert(result.data.message);
            } else if (result && result.data && result.data.online) {
                alert('Connected!\nHostname: ' + result.data.hostname + '\nVersion: ' + result.data.version + '\nCPU: ' + result.data.cpu + '%\nMemory: ' + result.data.memory + '%');
            } else {
                alert('Failed: ' + (result && result.data ? result.data.message || 'Unknown error' : 'Unknown error'));
            }
        }).catch(function(err) {
            console.error('Device connection test failed:', err);
            AC.showError('Error: ' + err.message);
        })
        .finally(function() { btn.textContent = orig; btn.disabled = false; });
    }

    // Device form submit
    var revealSecretForm = document.getElementById('reveal-secret-form');
    if (revealSecretForm) {
        revealSecretForm.addEventListener('submit', function(e) {
            e.preventDefault();
            submitRevealSecret();
        });
    }

    var deviceForm = document.getElementById('device-form');
    if (deviceForm) {
        deviceForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var id = document.getElementById('device-id').value;
            var snmpVersion = document.getElementById('device-snmp-version').value || '2c';
            var data = {
                name: document.getElementById('device-name').value,
                ip_address: document.getElementById('device-ip').value,
                snmp_port: parseInt(document.getElementById('device-snmp-port').value),
                snmp_version: snmpVersion,
                vendor: document.getElementById('device-vendor').value || 'generic',
                location: document.getElementById('device-location').value,
                description: document.getElementById('device-description').value,
                wan_speed_mbps: parseInt(document.getElementById('device-wan-speed').value),
                enabled: document.getElementById('device-enabled').checked,
                public_visible: document.getElementById('device-public-visible').checked
            };
            // Secrets are sent only when the user actually entered a new value, so
            // editing any other field never overwrites a stored secret. (The
            // server also drops blanks/masks, but not sending them at all is
            // cleaner and keeps the masked placeholder from being re-persisted.)
            var community = document.getElementById('device-community').value;
            if (community && !/^\*+$/.test(community)) data.snmp_community = community;
            if (snmpVersion === '3') {
                data.snmpv3_username = document.getElementById('device-v3-username').value;
                data.snmpv3_auth_type = document.getElementById('device-v3-auth-type').value;
                var authPass = document.getElementById('device-v3-auth-pass').value;
                if (authPass && !/^\*+$/.test(authPass)) data.snmpv3_auth_pass = authPass;
                data.snmpv3_priv_type = document.getElementById('device-v3-priv-type').value;
                var privPass = document.getElementById('device-v3-priv-pass').value;
                if (privPass && !/^\*+$/.test(privPass)) data.snmpv3_priv_pass = privPass;
            }
            var probeVal = document.getElementById('device-probe').value;
            var siteVal = document.getElementById('device-site').value;
            if (probeVal) data.probe_id = parseInt(probeVal);
            else data.probe_id = null;
            if (siteVal) data.site_id = parseInt(siteVal);
            else data.site_id = null;

            var sshUsername = document.getElementById('device-ssh-username').value;
            var sshPassword = document.getElementById('device-ssh-password').value;
            if (sshUsername) data.ssh_username = sshUsername;
            if (sshPassword && !/^\*+$/.test(sshPassword)) data.ssh_password = sshPassword;
            data.ssh_port = parseInt(document.getElementById('device-ssh-port').value) || 22;
            data.ssh_poll_interval = parseInt(document.getElementById('device-ssh-poll-interval').value) || 900;
            data.ssh_poll_enabled = document.getElementById('device-ssh-poll-enabled').checked;

            // REST-API config-automation credentials (vendor-specific shape).
            // Non-secret settings are always sent; the token is sent only when the
            // user entered a new value (blank/mask = keep current), like the other
            // secrets. FortiGate = one Bearer token; OPNsense = key:secret.
            data.api_port = parseInt(document.getElementById('device-api-port').value) || 443;
            data.api_insecure_tls = document.getElementById('device-api-insecure-tls').checked;
            var vendorSel = data.vendor;
            // A revealed-but-unedited credential is kept as-is: omit api_token so a
            // save never re-derives (or blocks on) an unchanged value.
            if (apiTokenRevealed) {
                // keep current — send nothing
            } else if (vendorSel === 'fortigate') {
                var apiTok = document.getElementById('device-api-token').value;
                if (apiTok && !/^\*+$/.test(apiTok)) data.api_token = apiTok;
            } else if (vendorSel === 'opnsense') {
                var apiKey = document.getElementById('device-api-key').value;
                var apiSecret = document.getElementById('device-api-secret').value;
                var keyEntered = apiKey && !/^\*+$/.test(apiKey);
                var secEntered = apiSecret && !/^\*+$/.test(apiSecret);
                // Send the combined credential only when BOTH parts are present, so
                // a half-entry never persists a broken "key:" / ":secret" token.
                if (keyEntered && secEntered) {
                    data.api_token = apiKey + ':' + apiSecret;
                } else if (keyEntered || secEntered) {
                    alert('OPNsense API access needs BOTH the key and the secret (or leave both blank to keep the current credential).');
                    return;
                }
            }

            // SSH polling needs credentials, but on EDIT a blank password means
            // "keep the stored one" — never force re-entry just to save an
            // unrelated change. Only require a password when there are no stored
            // credentials yet: a new device, or an existing one that has no SSH
            // username on record.
            if (data.ssh_poll_enabled) {
                if (!sshUsername) {
                    alert('SSH Username is required when SSH polling is enabled');
                    return;
                }
                var existingDevice = id ? currentDevices.find(function(x) { return x.id == id; }) : null;
                var hasStoredSSH = !!(existingDevice && existingDevice.ssh_username);
                if (!sshPassword && !hasStoredSSH) {
                    alert('SSH Password is required when SSH polling is enabled');
                    return;
                }
            }

            var method = id ? 'PUT' : 'POST';
            var url = id ? API_BASE + '/devices/' + id : API_BASE + '/devices';
            apiFetch(url, { method: method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) }).then(function() {
                closeDeviceModal();
                loadDevices();
                AC.showSuccess(id ? 'Device updated' : 'Device created');
            }).catch(function(err) {
                // Adding a device whose name belongs to a RETIRED device: names are
                // unique only among ACTIVE devices, so the operator picks: restore
                // that device (same id, history reattaches) with the form's
                // settings, or create a brand-new device that reuses the name
                // (`reuse_name: true`; the retired one keeps its own history).
                // Cancel keeps the form open so another name can be picked.
                var body = err && err.body;
                if (err && err.status === 409 && body && body.retired_device_id) {
                    var msg = 'A retired device named "' + data.name + '" exists (retired ' + formatDate(body.retired_at) +
                        ', history preserved). Restore it and apply these settings, or create a new device with this name?';
                    if (body.retired_count > 1) {
                        msg += ' ' + body.retired_count + ' retired devices share this name; Restore applies to the most recently retired one.';
                    }
                    return AC.choose(msg, {
                        title: 'Name belongs to a retired device',
                        options: [
                            { key: 'restore', label: 'Restore retired device' },
                            { key: 'create', label: 'Create new device' }
                        ],
                    }).then(function(choice) {
                        if (choice === 'restore') {
                            var settings = Object.assign({}, data);
                            delete settings.enabled; // restore re-enables; the server rejects it in the body
                            return restoreWithRename(body.retired_device_id, settings, data.name).then(function(done) {
                                if (!done) return;
                                closeDeviceModal();
                                loadDevices();
                            });
                        }
                        if (choice === 'create') {
                            var fresh = Object.assign({}, data, { reuse_name: true });
                            return apiFetch(url, { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(fresh) }).then(function() {
                                closeDeviceModal();
                                loadDevices();
                                AC.showSuccess('Device created');
                            }).catch(function(cerr) {
                                fwmonLog.error('Error creating device:', cerr);
                                AC.showError('Error saving device: ' + cerr.message);
                            });
                        }
                        // null: cancelled — leave the form open.
                    });
                }
                fwmonLog.error('Error saving device:', err);
                AC.showError('Error saving device: ' + err.message);
            });
        });
    }

    function editDevice(id) { showDeviceModal(id); }

    // Retire replaces delete: the device row is kept (retired_at set, polling
    // stops once the collector refreshes its device list) and every row of
    // telemetry, alerts and config history stays attached to the same id.
    // Permanent removal is a separate, admin-only purge.
    function retireDevice(id) {
        AC.confirm('Retire this device? Polling stops within a few minutes; all history is kept and it can be restored later.', {
            title: 'Retire device?',
            confirmLabel: 'Retire',
            danger: true,
        }).then(function(ok) {
            if (!ok) return;
            apiFetch(API_BASE + '/devices/' + id + '/retire', { method: 'POST' }).then(function() {
                loadDevices();
                AC.showSuccess('Device retired');
            }).catch(function(err) {
                fwmonLog.error('Error retiring device:', err);
                AC.showError('Error retiring device: ' + err.message);
            });
        });
    }

    // restoreWithRename POSTs /restore with `settings` (may be empty). When the
    // device's name is meanwhile held by an ACTIVE device the server answers
    // 409 "device name already in use"; then ask for a new name and retry with
    // it, so the restore + rename land in one statement. Resolves true when
    // the device was restored, false when the operator cancelled or the call
    // failed (the error is already shown).
    function restoreWithRename(id, settings, name) {
        settings = settings || {};
        var post = function(body) {
            var req = { method: 'POST' };
            if (Object.keys(body).length) req.body = JSON.stringify(body);
            return apiFetch(API_BASE + '/devices/' + id + '/restore', req);
        };
        return post(settings).then(function() {
            AC.showSuccess('Device restored');
            return true;
        }).catch(function(err) {
            if (err && err.status === 409 && /already in use/i.test(err.message || '')) {
                return AC.promptText('That name is now used by an active device. Enter a new name for the restored device:', {
                    title: 'Rename on restore',
                    label: 'New device name',
                    defaultValue: (name || 'device') + '-old',
                    confirmLabel: 'Restore',
                }).then(function(newName) {
                    if (!newName) return false;
                    return post(Object.assign({}, settings, { name: newName })).then(function() {
                        AC.showSuccess('Device restored as ' + newName);
                        return true;
                    }).catch(function(rerr) {
                        fwmonLog.error('Error restoring device:', rerr);
                        AC.showError('Error restoring device: ' + rerr.message);
                        return false;
                    });
                });
            }
            fwmonLog.error('Error restoring device:', err);
            AC.showError('Error restoring device: ' + err.message);
            return false;
        });
    }

    function restoreDevice(id) {
        var dev = currentDevices.find(function(x) { return Number(x.id) === Number(id); });
        restoreWithRename(id, {}, dev ? dev.name : '').then(function(done) {
            if (done) loadDevices();
        });
    }

    // ---- Connection Diagram ----
    // Cytoscape is lazy-loaded (v0.10.214, bundle C3). The diagram bundle
    // (~421 KB) only fetches the first time an operator opens the
    // Connections tab. Subsequent draws are cached.
    // getConnFocusParam parses ?focus=site:ID | device:ID off the Connections URL
    // (set when the operator clicks "View on map" / a device in the NOC tab).
    function getConnFocusParam() {
        var m = /[?&]focus=(site|device):([^&]+)/.exec(window.location.search || '');
        if (!m) return null;
        // A malformed percent-escape makes decodeURIComponent throw a URIError;
        // catching it stops a bad ?focus= from aborting drawConnectionDiagram and
        // wiping the just-rendered map (audit L6).
        var id;
        try { id = decodeURIComponent(m[2]); } catch (e) { return null; }
        return { kind: m[1], id: id };
    }

    function drawConnectionDiagram() {
        if (currentDevices.length === 0) {
            var host = document.getElementById('connection-diagram');
            if (host) {
                host.innerHTML =
                    '<div class="loading" style="padding:60px 20px;">Add devices to see the network diagram</div>';
            }
            return;
        }

        var diagramHost = document.getElementById('connection-diagram');
        if (diagramHost && !window.FWDiagram) {
            diagramHost.innerHTML =
                '<div class="loading" style="padding:60px 20px;">Loading network diagram…</div>';
        }

        AC.loadCytoscape().then(function() {
            if (!window.FWDiagram) return;
            if (!FWDiagram.Panels.getCurrentPanelConnId()) {
                var panelContainer = document.getElementById('conn-detail-panel-container');
                if (panelContainer) panelContainer.innerHTML = '';
            }
            FWDiagram.init('connection-diagram');
            var siteNames = {};
            currentSites.forEach(function(s) { siteNames[s.id] = s.name; });
            FWDiagram.setCallbacks(
                function(conn) { FWDiagram.Panels.showRichConnDetailPanel(conn); },
                function(deviceId, offnetOnly) { FWDiagram.Panels.showRichVPNDetailPanel(deviceId, offnetOnly, currentDevices, currentVpnMap); }
            );
            // Retired devices have no connections (retire drops them) and must
            // not appear as nodes on the map.
            FWDiagram.render(activeDevices(), currentConnections, deviceSiteMap, currentVpnMap, siteNames);
            // Seed the alert-severity overlay immediately (don't wait for the first
            // 15s poll) so devices already alerting pulse on first open.
            pollConnectionStatuses();
            // Apply a deep-link focus (?focus=site:ID | device:ID) from the NOC tab.
            // focusNode queues internally until layout completes if needed.
            var focus = getConnFocusParam();
            if (focus) FWDiagram.focusNode(focus.kind, focus.id);
        }).catch(function(err) {
            console.error('Failed to load network diagram bundle:', err);
            if (diagramHost) {
                diagramHost.innerHTML =
                    '<div class="error" style="padding:60px 20px;color:var(--fwmon-sig-crit);">Failed to load network diagram. Try refreshing the page.</div>';
            }
        });
    }
    window.drawConnectionDiagram = drawConnectionDiagram;

    function populateDeviceSelects() {
        ['connection-source', 'connection-dest'].forEach(function(sid) {
            var sel = document.getElementById(sid);
            sel.innerHTML = activeDevices().map(function(d) {
                return '<option value="' + d.id + '">' + escapeHtml(d.name) + ' (' + escapeHtml(d.ip_address) + ')</option>';
            }).join('');
        });
    }

    function showConnectionModal(id) {
        if (activeDevices().length < 2) { alert('You need at least 2 active devices'); return; }
        AC.openModal('connection-modal');
        document.getElementById('connection-form').reset();
        document.getElementById('connection-id').value = id || '';
        populateDeviceSelects();
        if (id) {
            var conn = null;
            for (var i = 0; i < currentConnections.length; i++) {
                if (currentConnections[i].id === id) { conn = currentConnections[i]; break; }
            }
            if (conn) {
                document.getElementById('connection-name').value = conn.name;
                document.getElementById('connection-type').value = conn.connection_type || 'ipsec';
                document.getElementById('connection-notes').value = conn.notes || '';
                document.getElementById('connection-source').value = conn.source_device_id;
                document.getElementById('connection-dest').value = conn.dest_device_id;
                document.querySelector('#connection-modal h2').textContent = 'Edit Connection';
            }
        } else {
            document.querySelector('#connection-modal h2').textContent = 'Add Connection';
        }
    }
    function closeConnectionModal() { AC.closeModal('connection-modal'); }

    // Connection form submit
    var connectionForm = document.getElementById('connection-form');
    if (connectionForm) {
        connectionForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var id = document.getElementById('connection-id').value;
            var data = {
                name: document.getElementById('connection-name').value,
                source_device_id: parseInt(document.getElementById('connection-source').value),
                dest_device_id: parseInt(document.getElementById('connection-dest').value),
                connection_type: document.getElementById('connection-type').value,
                notes: document.getElementById('connection-notes').value
            };
            var method = id ? 'PUT' : 'POST';
            var url = id ? API_BASE + '/connections/' + id : API_BASE + '/connections';
            apiFetch(url, { method: method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data) }).then(function() {
                closeConnectionModal();
                loadConnections();
                AC.showSuccess(id ? 'Connection updated' : 'Connection created');
            }).catch(function(err) {
                console.error('Error saving connection:', err);
                AC.showError('Error saving connection: ' + err.message);
            });
        });
    }

    function deleteConnection(id) {
        AC.confirm('Delete this connection?', {
            title: 'Delete connection?',
            confirmLabel: 'Delete',
            danger: true,
        }).then(function(ok) {
            if (!ok) return;
            apiFetch(API_BASE + '/connections/' + id, { method: 'DELETE' }).then(function() {
                loadConnections();
                AC.showSuccess('Connection deleted');
            }).catch(function(err) {
                console.error('Error deleting connection:', err);
                AC.showError('Error deleting connection: ' + err.message);
            });
        });
    }

    // ---- Settings Actions ----
    function changePassword() {
        var current = document.getElementById('current-password').value;
        var newPass = document.getElementById('new-password').value;
        var confirmPass = document.getElementById('confirm-password').value;
        if (!current || !newPass || !confirmPass) { alert('Please fill in all password fields'); return; }
        if (newPass !== confirmPass) { alert('New passwords do not match'); return; }
        if (newPass.length < 8) { alert('Password must be at least 8 characters'); return; }
        // "Also remove all my passkeys" (ticked by default; the row is only
        // visible when passkeys are enabled). The server treats an absent
        // field as true, so a missing checkbox keeps that default explicit.
        var removePasskeysBox = document.getElementById('change-password-remove-passkeys');
        var removePasskeys = removePasskeysBox ? removePasskeysBox.checked : true;
        apiFetch(API_BASE + '/settings/password', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ current_password: current, new_password: newPass, remove_passkeys: removePasskeys })
        }).then(function(result) {
            if (result && result.success) {
                alert(result.message);
                document.getElementById('current-password').value = '';
                document.getElementById('new-password').value = '';
                document.getElementById('confirm-password').value = '';
                if (removePasskeysBox) { removePasskeysBox.checked = true; }
            } else { alert('Error: ' + (result && result.error ? result.error : 'Unknown error')); }
        }).catch(function(err) {
            console.error('Password change failed:', err);
            AC.showError('Error: ' + err.message);
        });
    }

    function saveSettings() {
        var settings = [];
        var hasError = false;
        
        document.querySelectorAll('#settings-alerts input').forEach(function(input) {
            settings.push({ key: input.name, value: input.type === 'checkbox' ? String(input.checked) : input.value, category: 'alerts', type: input.type === 'checkbox' ? 'bool' : 'string' });
        });
        document.querySelectorAll('#settings-notifications input').forEach(function(input) {
            // Mirror the #settings-smtp guard: never send the redaction mask back
            // as a value — the server also skips masked secrets (LC-37), this keeps
            // the payload honest and the two collectors consistent.
            if (input.type === 'password' && input.value === '********') return;
            settings.push({ key: input.name, value: input.type === 'checkbox' ? String(input.checked) : input.value, category: 'notifications', type: input.type === 'checkbox' ? 'bool' : 'string', is_secret: input.type === 'password' });
        });
        document.querySelectorAll('#settings-smtp input').forEach(function(input) {
            if (input.type === 'password' && input.value === '********') return;
            settings.push({ key: input.name, value: input.value, category: 'notifications', type: 'string', is_secret: input.type === 'password' });
        });
        document.querySelectorAll('#display-settings input').forEach(function(input) {
            if (input.name === 'display_timezone') return; // skip, added explicitly below
            settings.push({ key: input.name, value: input.type === 'checkbox' ? String(input.checked) : input.value, category: 'display', type: input.type === 'checkbox' ? 'bool' : 'string' });
        });
        // Kept out of #display-settings deliberately: that block is round-tripped
        // through /display-settings, which only knows the public-dashboard keys,
        // so an input placed there would save but never load its stored value
        // back. This one reads from the generic settings list in loadSettings.
        document.querySelectorAll('#admin-dashboard-settings input').forEach(function(input) {
            settings.push({ key: input.name, value: input.value.trim(), category: 'display', type: 'string' });
        });
        var reportsSection = document.getElementById('settings-reports');
        var dailyEnabled = reportsSection.querySelector('input[name="report_daily_enabled"]') && reportsSection.querySelector('input[name="report_daily_enabled"]').checked;
        var weeklyEnabled = reportsSection.querySelector('input[name="report_weekly_enabled"]') && reportsSection.querySelector('input[name="report_weekly_enabled"]').checked;
        document.querySelectorAll('#settings-reports input, #settings-reports select').forEach(function(el) {
            if (el.tagName === 'INPUT' && el.name === 'report_daily_time') {
                if (dailyEnabled && el.value && !/^\d{2}:\d{2}$/.test(el.value)) {
                    AC.showError('Daily report time must be in HH:MM format (e.g., 08:00)');
                    hasError = true;
                    return;
                }
            }
            if (el.tagName === 'INPUT' && el.name === 'report_weekly_day') {
                if (weeklyEnabled && el.value) {
                    var validDays = ['monday','tuesday','wednesday','thursday','friday','saturday','sunday'];
                    if (validDays.indexOf(el.value.toLowerCase()) === -1) {
                        AC.showError('Weekly report day must be a day of the week (e.g., Monday)');
                        hasError = true;
                        return;
                    }
                }
            }
            settings.push({ key: el.name, value: el.type === 'checkbox' ? String(el.checked) : el.value, category: 'reports', type: el.type === 'checkbox' ? 'bool' : 'string' });
        });
        if (hasError) return;
        document.querySelectorAll('#settings-spike input').forEach(function(input) {
            settings.push({ key: input.name, value: input.type === 'checkbox' ? String(input.checked) : input.value, category: 'spike', type: input.type === 'checkbox' ? 'bool' : 'string' });
        });
        document.querySelectorAll('#settings-detection input').forEach(function(input) {
            // value may be "" (blank = use default) — sent through so the server clears any prior override.
            settings.push({ key: input.name, value: input.value.trim(), category: 'detection', type: 'string' });
        });

        // Flow classification: the auto toggle and the network list. The list
        // is validated and canonicalised by the server; a rejected entry fails
        // the save with a message naming it.
        var flowHost = document.getElementById('settings-flow-classification');
        var flowAuto = document.getElementById('flow-internal-auto');
        var flowList = document.getElementById('flow-internal-networks');
        var flowChanged = !!(flowHost && flowAuto && flowList) &&
            flowHost.getAttribute('data-loaded') !== String(flowAuto.checked) + '|' + flowList.value.trim();
        document.querySelectorAll('#settings-flow-classification input, #settings-flow-classification textarea').forEach(function(el) {
            settings.push({ key: el.name, value: el.type === 'checkbox' ? String(el.checked) : el.value.trim(), category: 'flows', type: el.type === 'checkbox' ? 'bool' : 'string' });
        });

        document.querySelectorAll('#settings-retention input').forEach(function(input) {
            // Blank is POSTED, not skipped — that is how a severity is re-coupled
            // to the default. Blank and "0" are different: blank inherits, 0 keeps
            // forever, and the server distinguishes them via a sentinel.
            settings.push({ key: input.name, value: input.value.trim(), category: 'retention', type: 'string' });
        });
        document.querySelectorAll('#settings-data-retention input').forEach(function(input) {
            // Same shape as the syslog retention fields: blank is POSTED so the
            // server clears the stored override and the knob inherits its
            // RETENTION_* environment key / the built-in default.
            settings.push({ key: input.name, value: input.value.trim(), category: 'retention', type: 'string' });
        });

        var tzSel = document.getElementById('display-timezone');
        if (tzSel && tzSel.value) {
            settings.push({ key: 'display_timezone', value: tzSel.value, category: 'display', type: 'string' });
            AC.setTimezone(tzSel.value);
        }

        apiFetch(API_BASE + '/settings', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(settings) }).then(function(result) {
            AC.showSuccess('Settings saved!');
            // v0.10.224: surface server-side mutation warnings (e.g.
            // "Trimmed leading/trailing whitespace from smtp_password
            // before encrypting"). These previously happened silently;
            // the operator had no way to tell whether their stored
            // password matched what they typed. Each warning becomes
            // its own toast so they can't be missed even with a busy
            // save flow.
            var warnings = (result && result.data && Array.isArray(result.data.warnings)) ? result.data.warnings : [];
            warnings.forEach(function(w) { AC.showError(w); });
            // v0.11.14: saved values are the new clean baseline — hides the
            // sticky save bar. On save error the bar correctly stays up.
            if (window.FwmonSettingsUI) FwmonSettingsUI.snapshotBaseline();
            // The server stores the network list canonically and the set in
            // effect changes with it: re-render the card so both show now
            // (the re-render re-snapshots the baseline when it completes).
            if (flowChanged) loadSettings();
        }).catch(function(err) {
            console.error('Settings save failed:', err);
            AC.showError('Error: ' + err.message);
        });
    }

    function testEmail() {
        var resultEl = document.getElementById('test-email-result');
        resultEl.innerHTML = '<div style="color:var(--fwmon-text-faint);font-size:0.85rem;">Running diagnostic… (this can take a few seconds)</div>';
        var toOverride = document.getElementById('test-email-to-override');
        var body = toOverride && toOverride.value.trim()
            ? JSON.stringify({ to: toOverride.value.trim() })
            : '{}';

        apiFetch(API_BASE + '/settings/test-email', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: body
        }).then(function(result) {
            var d = (result && result.data) || {};
            renderSMTPTrace(resultEl, d);
        }).catch(function(e) {
            resultEl.innerHTML = '<div style="color:var(--fwmon-sig-crit);font-weight:500;">Request failed: ' + escapeHtml(e.message || 'unknown') + '</div>';
        });
    }

    // renderSMTPTrace — pretty-print the verbose SMTP trace returned by
    // /api/settings/test-email (v0.10.220, bundle I). Each step renders
    // as a row with status pill, timing, detail (what we tried) and the
    // server's response. Failed step is anchored top.
    function renderSMTPTrace(host, d) {
        var ok = !!d.success;
        var trace = Array.isArray(d.trace) ? d.trace : [];
        var headerColor = ok ? '#3fb950' : '#f85149';
        var headerIcon = ok ? '✓' : '✗';

        // v0.10.224: reverted v0.10.223's username/length metadata.
        // swaks' --auth-hide-password convention explicitly keeps
        // credential data out of test transcripts; mail-admin UIs
        // (Mailcow, Mailu, Postal) follow the same line. The "did your
        // password get mutated?" signal that password_len was trying
        // to provide is now surfaced at SAVE time as a warning toast
        // when TrimSpace actually changes the value — see
        // UpdateSettings in handlers_settings.go.
        var meta =
            '<div style="display:flex;gap:14px;flex-wrap:wrap;font-size:0.78rem;color:var(--fwmon-text-faint);margin-bottom:6px;">' +
            '<span><strong>Host:</strong> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(d.host || '') + ':' + escapeHtml(String(d.port || '')) + '</span></span>' +
            '<span><strong>From:</strong> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(d.from || '') + '</span></span>' +
            '<span><strong>To:</strong> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(d.to || '') + '</span></span>' +
            '<span><strong>Auth:</strong> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(d.auth_method || 'none') + '</span></span>' +
            '<span><strong>Total:</strong> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(String(d.total_ms || 0)) + ' ms</span></span>' +
            '</div>';

        var summary =
            '<div style="font-size:0.95rem;font-weight:500;color:' + headerColor + ';margin-bottom:8px;">' +
            headerIcon + ' ' + escapeHtml(d.message || (ok ? 'OK' : 'Failed')) + '</div>';

        var rows = trace.map(function(s) {
            var statusColor, statusBg, statusLabel;
            if (s.status === 'ok') {
                statusColor = '#3fb950'; statusBg = 'rgba(63,185,80,0.15)'; statusLabel = 'OK';
            } else if (s.status === 'skipped') {
                statusColor = '#8b949e'; statusBg = 'rgba(139,148,158,0.15)'; statusLabel = 'SKIP';
            } else {
                statusColor = '#f85149'; statusBg = 'rgba(248,81,73,0.15)'; statusLabel = 'FAIL';
            }
            var responseRow = s.response
                ? '<div style="color:var(--fwmon-text-faint);font-size:0.78rem;margin-top:4px;"><span style="color:var(--fwmon-text-faint);">response:</span> <span class="mono" style="color:var(--fwmon-text-dim);">' + escapeHtml(s.response) + '</span></div>'
                : '';
            var errorRow = s.error
                ? '<div style="color:var(--fwmon-sig-crit);font-size:0.82rem;margin-top:4px;font-family:monospace;background:rgba(248,81,73,0.08);padding:6px 8px;border-radius:4px;border-left:3px solid #f85149;">' + escapeHtml(s.error) + '</div>'
                : '';
            // v0.10.224: operator-facing remediation hint. Distinct
            // styling from the error row so the operator can scan past
            // the wire-protocol error and land on the actionable next
            // step (e.g. "check Dovecot auth log on the mail server").
            var hintRow = s.hint
                ? '<div style="color:var(--fwmon-accent);font-size:0.8rem;margin-top:6px;background:rgba(56,139,253,0.08);padding:6px 8px;border-radius:4px;border-left:3px solid #1f6feb;line-height:1.5;"><strong style="color:var(--fwmon-accent);">Next step:</strong> ' + escapeHtml(s.hint) + '</div>'
                : '';
            return '<tr>' +
                '<td style="padding:6px 10px;border-bottom:1px solid var(--fwmon-border);vertical-align:top;">' +
                    '<span style="background:' + statusBg + ';color:' + statusColor + ';padding:2px 8px;border-radius:10px;font-size:0.7rem;font-weight:600;letter-spacing:0.4px;">' + statusLabel + '</span>' +
                '</td>' +
                '<td class="mono" style="padding:6px 10px;border-bottom:1px solid var(--fwmon-border);vertical-align:top;font-size:0.82rem;color:var(--fwmon-text-dim);font-weight:600;">' +
                    escapeHtml(s.step) +
                '</td>' +
                '<td style="padding:6px 10px;border-bottom:1px solid var(--fwmon-border);vertical-align:top;">' +
                    '<div style="color:var(--fwmon-text-dim);font-size:0.82rem;">' + escapeHtml(s.detail || '') + '</div>' +
                    responseRow + errorRow + hintRow +
                '</td>' +
                '<td class="mono" style="padding:6px 10px;border-bottom:1px solid var(--fwmon-border);vertical-align:top;text-align:right;color:var(--fwmon-text-faint);font-size:0.78rem;">' +
                    escapeHtml(String(s.duration_ms || 0)) + ' ms' +
                '</td>' +
            '</tr>';
        }).join('');

        var table = trace.length === 0 ? '' :
            '<table style="width:100%;border-collapse:collapse;background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;overflow:hidden;">' +
                '<thead><tr>' +
                    '<th style="text-align:left;color:var(--fwmon-text-faint);font-weight:500;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.5px;padding:6px 10px;border-bottom:1px solid var(--fwmon-border);background:var(--fwmon-card-bg);width:60px;"></th>' +
                    '<th style="text-align:left;color:var(--fwmon-text-faint);font-weight:500;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.5px;padding:6px 10px;border-bottom:1px solid var(--fwmon-border);background:var(--fwmon-card-bg);width:110px;">Step</th>' +
                    '<th style="text-align:left;color:var(--fwmon-text-faint);font-weight:500;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.5px;padding:6px 10px;border-bottom:1px solid var(--fwmon-border);background:var(--fwmon-card-bg);">Action / Server response</th>' +
                    '<th style="text-align:right;color:var(--fwmon-text-faint);font-weight:500;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.5px;padding:6px 10px;border-bottom:1px solid var(--fwmon-border);background:var(--fwmon-card-bg);width:70px;">Time</th>' +
                '</tr></thead>' +
                '<tbody>' + rows + '</tbody>' +
            '</table>';

        host.innerHTML = summary + meta + table;
    }

    function testWebhook(type) {
        var resultEl = document.getElementById('test-webhook-result');
        resultEl.textContent = 'Sending...';
        resultEl.style.color = '#8b949e';
        var urlInput = document.querySelector('#settings-notifications input[name="' + type + '"]');
        var url = urlInput ? urlInput.value : '';
        apiFetch(API_BASE + '/settings/test-webhook', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ type: type, url: url })
        }).then(function(result) {
            if (result && result.data && result.data.success) {
                resultEl.textContent = result.data.message;
                resultEl.style.color = '#3fb950';
            } else {
                resultEl.textContent = (result && result.data ? result.data.message : '') || 'Failed';
                resultEl.style.color = '#f85149';
            }
        }).catch(function(e) { resultEl.textContent = 'Error: ' + e.message; resultEl.style.color = '#f85149'; });
    }

    // ---- Logout ----
    var logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
        logoutBtn.addEventListener('click', function(e) {
            e.preventDefault();
            apiFetch('/admin/api/logout', { method: 'POST' }).then(function() {
                window.location.href = '/';
            }).catch(function() {
                window.location.href = '/';
            });
        });
    }

    // ---- Flow classification (Settings → Detection) ----
    // The operator's own networks: an auto toggle (derive them from the
    // monitored devices) and a list. Below them, the EFFECTIVE list the server
    // classifies against, with where each entry came from, so it is visible
    // exactly why an address counts as inside — and whether a WAN segment
    // slipped in through auto-derivation.
    var FLOW_NET_SOURCES = { manual: 'Listed here', interface: 'Device address', subnet: 'Device subnet', management: 'Device management address' };

    function renderFlowClassification(settings) {
        var host = document.getElementById('settings-flow-classification');
        if (!host) return;
        var get = function(k) {
            var f = settings.find(function(x) { return x.key === k; });
            return f ? f.value : null;
        };
        var auto = get('flow_internal_auto') !== 'false';
        var list = get('flow_internal_networks') || '';
        // What was loaded, so a save re-renders the card only when it changed.
        host.setAttribute('data-loaded', String(auto) + '|' + list);
        host.innerHTML =
            '<div class="toggle-row"><label for="flow-internal-auto">Derive from monitored devices (their interface addresses and subnets)</label>' +
            '<input type="checkbox" id="flow-internal-auto" name="flow_internal_auto"' + (auto ? ' checked' : '') + '></div>' +
            '<div class="setting-item"><label for="flow-internal-networks">Your networks — one per line (CIDR or address)</label>' +
            '<textarea id="flow-internal-networks" name="flow_internal_networks" rows="5" spellcheck="false" autocomplete="off" ' +
            'class="fwmon-flow-networks" placeholder="203.0.113.0/24&#10;198.51.100.10&#10;2001:db8::/32">' + escapeHtml(list) + '</textarea></div>';
        loadFlowEffectiveNetworks();
        loadFlowReclassStatus(list);
    }

    // The reclassification progress on the Flow Classification card, and the
    // hint to add public networks while a run is going and the list is empty.
    function loadFlowReclassStatus(list) {
        var el = document.getElementById('settings-flow-reclass-status');
        var hint = document.getElementById('settings-flow-reclass-hint');
        if (!el) return;
        apiFetch(API_BASE + '/flows/reclassify/status').then(function(result) {
            var v = (result && result.data) || {};
            var text = AC.flowReclassText(v);
            if (!text && v.phase === 'done') {
                text = v.vacuum_hint
                    ? 'Flow history is classified with the current networks. The rewrite left dead rows behind. To reclaim the space, run VACUUM (PARALLEL 0, ANALYZE) flow_rollups with maintenance_work_mem set to 1GB for that session. docs/OPERATIONS.md has the exact command.'
                    : 'Flow history is classified with the current networks.';
            }
            el.textContent = text;
            if (hint) hint.hidden = !(v.phase && v.phase !== 'done' && v.phase !== 'rebuilding' && !(list || '').trim());
        }).catch(function(e) {
            el.textContent = '';
            if (window.fwmonLog) fwmonLog.warn('Settings: reclassification status unavailable', e);
        });
    }

    function reapplyFlowClassification() {
        AC.confirm('Re-classify all stored flow history with the current networks? This rewrites most flow rows in the background — hours of work on a large database, run a couple of minutes at a time. A run already in progress restarts from the beginning.', {
            title: 'Reapply to history?',
            confirmLabel: 'Reapply'
        }).then(function(ok) {
            if (!ok) return;
            return apiFetch(API_BASE + '/flows/reclassify', { method: 'POST' }).then(function(result) {
                AC.showSuccess('Reclassification queued — it starts within 5 minutes.');
                var list = document.getElementById('flow-internal-networks');
                loadFlowReclassStatus(list ? list.value : '');
            });
        }).catch(function(err) {
            AC.showError('Error: ' + (err && err.message ? err.message : err));
        });
    }

    function loadFlowEffectiveNetworks() {
        var el = document.getElementById('settings-flow-effective');
        if (!el) return;
        el.textContent = 'Loading the networks in effect…';
        apiFetch(API_BASE + '/flows/internal-networks').then(function(result) {
            var nets = (result && result.data && result.data.networks) || [];
            if (!nets.length) {
                el.innerHTML = '<p class="fwmon-flow-effective-empty">Only the private ranges count as yours right now.</p>';
                return;
            }
            el.innerHTML = '<h3 class="fwmon-flow-effective-title">In effect now (' + nets.length + ')</h3>' +
                '<p class="fwmon-flow-effective-hint">If a provider segment appears here (a WAN interface with a wide mask), turn off deriving from devices and list your ranges instead.</p>' +
                '<ul class="fwmon-flow-effective-list">' + nets.map(function(n) {
                    return '<li><code>' + escapeHtml(n.cidr) + '</code> <span>' +
                        escapeHtml(FLOW_NET_SOURCES[n.source] || n.source) +
                        (n.device ? ' · ' + escapeHtml(n.device) : '') + '</span></li>';
                }).join('') + '</ul>';
        }).catch(function(e) {
            el.textContent = 'Could not load the networks in effect.';
            if (window.fwmonLog) fwmonLog.error('Failed to load internal networks:', e);
        });
    }

    // ---- URL-based tab activation ----
    function activateTabFromUrl() {
        var path = window.location.pathname.replace(/\/$/, '');
        var segments = path.split('/');
        var lastSegment = segments[segments.length - 1];
        // Only SPA tabs hosted inside admin.html. Standalone pages (probes,
        // sites, irc) are served as their own HTML documents and never reach
        // this code, so they must NOT be mapped here (see SPA_PAGES).
        var pageMap = { 'dashboard':'dashboard', 'devices':'devices', 'connections':'connections',
            'settings':'settings', 'reports':'reports', 'syslog':'syslog', 'flows':'flows', 'noc':'noc', 'alerts':'alerts', 'traps':'traps',
            'events':'events',
            'alerting':'alerting', 'alert-policies':'alert-policies', 'event-rules':'event-rules', 'ipsec':'ipsec', 'maintenance':'maintenance', 'audit':'audit', 'profile':'profile', 'threat-intel':'threat-intel',
            'probes':'probes', 'sites':'sites', 'irc':'irc' };
        var page = pageMap[lastSegment];
        if (page) {
            document.querySelectorAll('.nav-item').forEach(function(i) { i.classList.remove('active'); });
            var navItem = document.querySelector('.nav-item[data-page="' + page + '"]');
            if (navItem) navItem.classList.add('active');
            document.querySelectorAll('.page').forEach(function(p) { p.classList.remove('active'); });
            var pageEl = document.getElementById('page-' + page);
            if (pageEl) pageEl.classList.add('active');
            document.getElementById('page-title').textContent = navItem ? navItem.textContent.trim() : page;
            return page;
        }
        return 'dashboard';
    }

    // ---- Alert Policies ----
    var currentPolicies = [];
    // ALERT_TYPES drives the per-type rules table in the policy modal.
    //
    // SOURCE OF TRUTH: internal/models/models.go — the AlertType consts
    // (AlertTypeCPUHigh … AlertTypeTestAlert). There is no API endpoint that
    // exposes the registry, so this list MUST be kept in lockstep with the Go
    // enum: PUT /alert-policies/:id/rules is a full REPLACE server-side
    // (internal/database/alerts.go BatchUpsertAlertRules deletes all rules
    // for the policy, then inserts the payload), so any type missing here
    // would be un-tunable from the UI. As a second line of defense,
    // collectRules() also carries through any existing rule whose type is
    // not rendered (see policyUnrenderedRules) so unknown/future types are
    // never silently destroyed by a UI save (LC-31).
    var ALERT_TYPES = [
        // Poller metric thresholds
        'CPU_HIGH','MEMORY_HIGH','DISK_HIGH','SESSIONS_HIGH','TRAFFIC_SPIKE',
        // Availability / interfaces / VPN
        'DEVICE_OFFLINE','INTERFACE_DOWN','INTERFACE_ERRORS','VPN_TUNNEL_DOWN',
        // Config & SSH integrity
        'CONFIG_CHANGE','SSH_HOST_KEY_CHANGED',
        // Probe pipeline health
        'PROBE_DATA_LAG','PROBE_DATA_TRUNCATED','TELEMETRY_STALE',
        // HA cluster events
        'HA_HEARTBEAT_FAIL','HA_MEMBER_DOWN','HA_MEMBER_UP','HA_STATE_CHANGE','HA_SWITCH',
        // Syslog severity escalations
        'SYSLOG_EMERGENCY','SYSLOG_ALERT','SYSLOG_CRITICAL',
        // sFlow detection engine — SFLOW_SECURITY is the consolidated security
        // alert (port scan / threat-intel / data-exfil / super-spreader / C2);
        // SFLOW_SECURITY_DIGEST is the cross-source storm rollup (v0.11.46; carries
        // the per-policy storm_sources threshold); the rest are operational detectors.
        'SFLOW_SECURITY','SFLOW_SECURITY_DIGEST','SFLOW_AGENT_DROPS','SFLOW_CLEARTEXT','SFLOW_UNEXPECTED_EGRESS','SFLOW_SAMPLING_BACKOFF','SFLOW_CAPACITY',
        // Tranche 4 Phase 1: victim-keyed DDoS + sampling-rate guard
        'SFLOW_DDOS_VOLUMETRIC','SFLOW_DDOS_PREFIX','SFLOW_SAMPLING_RATE_CHANGE',
        // Tranche 4 Phase 2: syslog-sourced deny detectors. deny_storm folds
        // into SFLOW_SECURITY (not listed here — never emitted independently);
        // the victim-keyed and policy-gap detectors emit their own type.
        'SFLOW_DENY_STORM_VICTIM','SFLOW_DENIED_THEN_ALLOWED',
        // Test fire
        'TEST_ALERT'
    ];

    // Rules on the policy being edited whose alert_type is NOT in
    // ALERT_TYPES (created via the API, or a type added server-side before
    // this list caught up). They are invisible in the modal but must survive
    // the save — the server's rules PUT is delete-all-then-insert.
    var policyUnrenderedRules = [];

    function loadAlertPolicies() {
        apiFetch(API_BASE + '/alert-policies').then(function(result) {
            if (!result) return;
            currentPolicies = result.data || [];
            document.getElementById('ap-total').textContent = currentPolicies.length;
            renderPoliciesTable(currentPolicies);
        }).catch(function(e) { console.error('Failed to load policies:', e); });
    }

    function renderPoliciesTable(policies) {
        var grid = document.getElementById('alert-policies-grid');
        if (!grid) return;
        var html = policies.map(function(p) {
            var ruleCount = (p.rules || []).length;
            
            var emailClass = p.notify_email ? 'active email' : 'inactive';
            var slackClass = p.notify_slack ? 'active slack' : 'inactive';
            var discordClass = p.notify_discord ? 'active discord' : 'inactive';
            var webhookClass = p.notify_webhook ? 'active webhook' : 'inactive';
            
            var escVal = p.escalation_enabled ? p.escalation_minutes + 'm (' + p.escalation_repeat + 'x)' : 'Disabled';
            var desc = p.description ? escapeHtml(p.description) : '<span style="color:var(--fwmon-text-mute);font-style:italic">No description provided</span>';
            
            return '<div class="policy-card card" style="display:flex;flex-direction:column;justify-content:space-between;min-height:240px;padding:20px;">' +
                '<div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px;">' +
                    '<h3 style="font-size:1.1rem;font-weight:600;color:var(--fwmon-text);margin:0;font-family:\'Outfit\',sans-serif;">' + escapeHtml(p.name) + '</h3>' +
                    (p.is_default ? '<span class="badge info">DEFAULT</span>' : '') +
                '</div>' +
                '<div style="font-size:0.82rem;color:var(--fwmon-text-faint);margin-bottom:16px;min-height:38px;line-height:1.4;">' + desc + '</div>' +
                '<div style="display:grid;grid-template-columns:repeat(3, 1fr);gap:10px;margin-bottom:20px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.04);border-radius:8px;padding:10px;">' +
                    '<div style="display:flex;flex-direction:column;align-items:center;text-align:center;">' +
                        '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;margin-bottom:2px;">Rules</span>' +
                        '<span style="font-size:0.85rem;font-weight:600;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + ruleCount + '</span>' +
                    '</div>' +
                    '<div style="display:flex;flex-direction:column;align-items:center;text-align:center;">' +
                        '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;margin-bottom:2px;">Cooldown</span>' +
                        '<span style="font-size:0.85rem;font-weight:600;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + p.cooldown_minutes + 'm</span>' +
                    '</div>' +
                    '<div style="display:flex;flex-direction:column;align-items:center;text-align:center;">' +
                        '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;margin-bottom:2px;">Escalate</span>' +
                        '<span style="font-size:0.78rem;font-weight:600;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + escVal + '</span>' +
                    '</div>' +
                '</div>' +
                '<div class="policy-card-channels" style="display:flex;gap:8px;margin-bottom:20px;align-items:center;">' +
                    '<span class="policy-channel-tag ' + emailClass + '">Email</span>' +
                    '<span class="policy-channel-tag ' + slackClass + '">Slack</span>' +
                    '<span class="policy-channel-tag ' + discordClass + '">Discord</span>' +
                    '<span class="policy-channel-tag ' + webhookClass + '">Webhook</span>' +
                '</div>' +
                '<div style="display:flex;justify-content:flex-end;gap:8px;border-top:1px solid rgba(255,255,255,0.05);padding-top:14px;">' +
                    '<button class="btn secondary sm" data-action="edit-policy" data-min-role="operator" data-id="' + p.id + '">Edit</button>' +
                    '<button class="btn secondary sm" data-action="clone-policy" data-min-role="operator" data-id="' + p.id + '">Clone</button>' +
                    (p.is_default ? '' : '<button class="btn secondary sm" data-action="delete-policy" data-min-role="operator" data-id="' + p.id + '">Delete</button>') +
                '</div>' +
            '</div>';
        }).join('');
        grid.innerHTML = html || '<div class="col-span-full card text-center p-8 text-[#8b949e]">No notification profiles configured</div>';
    }

    function showPolicyModal(id) {
        AC.openModal('policy-modal');
        document.getElementById('policy-modal-title').textContent = id ? 'Edit Notification Profile' : 'Create Notification Profile';
        document.getElementById('policy-form').reset();
        document.getElementById('policy-id').value = '';
        policyUnrenderedRules = [];

        if (id) {
            var p = currentPolicies.find(function(x) { return x.id === id; });
            if (!p) return;
            document.getElementById('policy-id').value = p.id;
            document.getElementById('policy-name').value = p.name;
            document.getElementById('policy-description').value = p.description || '';
            document.getElementById('policy-cooldown').value = p.cooldown_minutes;
            document.getElementById('policy-is-default').value = p.is_default ? 'true' : 'false';
            document.getElementById('policy-notify-email').checked = p.notify_email;
            document.getElementById('policy-notify-slack').checked = p.notify_slack;
            document.getElementById('policy-notify-discord').checked = p.notify_discord;
            document.getElementById('policy-notify-webhook').checked = p.notify_webhook;
            document.getElementById('policy-notify-pagerduty').checked = p.notify_pagerduty;
            document.getElementById('policy-notify-opsgenie').checked = p.notify_opsgenie;
            document.getElementById('policy-notify-teams').checked = p.notify_teams;
            renderEscalationSteps(parseEscSteps(p.escalation_steps));
            document.getElementById('policy-email-recipients').value = p.email_recipients || '';
            document.getElementById('policy-slack-url').value = p.slack_webhook_url || '';
            document.getElementById('policy-discord-url').value = p.discord_webhook_url || '';
            document.getElementById('policy-webhook-url').value = p.webhook_url || '';
            document.getElementById('policy-escalation-enabled').checked = p.escalation_enabled;
            document.getElementById('policy-escalation-minutes').value = p.escalation_minutes;
            document.getElementById('policy-escalation-repeat').value = p.escalation_repeat;
            // LC-31: preserve rules for alert types the table doesn't render
            // so saving the modal can't destroy them (server PUT = replace).
            policyUnrenderedRules = (p.rules || []).filter(function(r) {
                return ALERT_TYPES.indexOf(r.alert_type) === -1;
            });
            populateRulesTable(p.rules || []);
        } else {
            populateRulesTable([]);
        }
    }

    var ESC_CHANNELS = ['email', 'slack', 'discord', 'webhook', 'pagerduty', 'opsgenie', 'teams'];

    function parseEscSteps(raw) {
        if (!raw) { return []; }
        try { var v = JSON.parse(raw); return Array.isArray(v) ? v : []; } catch (e) { return []; }
    }

    function addEscalationStepRow(step) {
        var wrap = document.getElementById('policy-escalation-steps');
        var row = document.createElement('div');
        row.className = 'esc-step-row';
        row.style.cssText = 'display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:6px;padding:6px 8px;border:1px solid var(--fwmon-border);border-radius:8px;';
        var chans = (step.channels || []).reduce(function(m, c) { m[c] = true; return m; }, {});
        row.innerHTML =
            '<label style="font-size:0.8rem;">after <input type="number" class="esc-minutes sm" style="width:60px" min="1" max="1440" value="' + (step.after_minutes || 5) + '"> min</label>' +
            ESC_CHANNELS.map(function(c) {
                return '<label style="font-size:0.78rem;white-space:nowrap;"><input type="checkbox" class="esc-chan" value="' + c + '"' + (chans[c] ? ' checked' : '') + '> ' + c + '</label>';
            }).join('') +
            '<input type="text" class="esc-recipients" placeholder="email recipients override (optional)" style="flex:1;min-width:160px;font-size:0.8rem;" value="' + escapeHtml(step.recipients || '') + '">' +
            '<button type="button" class="btn danger sm" data-action="esc-del-step">✕</button>';
        wrap.appendChild(row);
    }

    function renderEscalationSteps(steps) {
        var wrap = document.getElementById('policy-escalation-steps');
        if (!wrap) { return; }
        wrap.innerHTML = '';
        (steps || []).forEach(addEscalationStepRow);
    }

    // collectEscalationSteps serializes the rows to the policy JSON ('' = none).
    function collectEscalationSteps() {
        var rows = document.querySelectorAll('#policy-escalation-steps .esc-step-row');
        var steps = [];
        rows.forEach(function(row) {
            var mins = parseInt(row.querySelector('.esc-minutes').value, 10) || 0;
            var channels = Array.prototype.slice.call(row.querySelectorAll('.esc-chan:checked')).map(function(cb) { return cb.value; });
            var recipients = row.querySelector('.esc-recipients').value.trim();
            if (mins > 0 && channels.length) {
                var st = { after_minutes: mins, channels: channels };
                if (recipients) { st.recipients = recipients; }
                steps.push(st);
            }
        });
        steps.sort(function(a, b) { return a.after_minutes - b.after_minutes; });
        return steps.length ? JSON.stringify(steps) : '';
    }

    function populateRulesTable(existingRules) {
        var tbody = document.getElementById('policy-rules-body');
        var ruleMap = {};
        existingRules.forEach(function(r) { ruleMap[r.alert_type] = r; });

        var html = ALERT_TYPES.map(function(type) {
            var r = ruleMap[type] || {};
            var severity = r.severity || '';
            var threshold = r.threshold || '';
            var clearThreshold = r.clear_threshold || '';
            var mode = r.mode || 'static';
            var zscoreK = r.zscore_k || '';
            var cooldown = (r.cooldown_minutes != null) ? r.cooldown_minutes : '';
            var storm = (r.storm_sources != null) ? r.storm_sources : '';
            // Only the storm-digest type carries a storm_sources threshold; it
            // rides in the cooldown cell (blank = inherit global, 0 = disable).
            var cooldownCell = '<input type="number" data-field="cooldown_minutes" value="' + cooldown + '" class="sm" style="width:60px" min="1">';
            if (type === 'SFLOW_SECURITY_DIGEST') {
                cooldownCell += ' <input type="number" data-field="storm_sources" value="' + storm + '" class="sm" style="width:58px" min="0" placeholder="storm" title="Storm digest threshold: distinct sources per site/detector before alerts collapse into one digest (blank = inherit global, 0 = disable)">';
            }

            function triState(field, val) {
                if (val === true) return '<select data-field="' + field + '" class="sm"><option value="">Inherit</option><option value="true" selected>On</option><option value="false">Off</option></select>';
                if (val === false) return '<select data-field="' + field + '" class="sm"><option value="">Inherit</option><option value="true">On</option><option value="false" selected>Off</option></select>';
                return '<select data-field="' + field + '" class="sm"><option value="" selected>Inherit</option><option value="true">On</option><option value="false">Off</option></select>';
            }

            // v48: the per-type Enabled checkbox is RETIRED — on/off authority
            // lives in Event Profile toggles (the server force-trues the column
            // on save, so a checkbox here would be a silent no-op).
            return '<tr data-alert-type="' + type + '">' +
                '<td style="font-size:12px">' + escapeHtml(type) + '</td>' +
                '<td><select data-field="severity" class="sm"><option value="">Inherit</option><option value="critical"' + (severity==='critical' ? ' selected' : '') + '>Critical</option><option value="warning"' + (severity==='warning' ? ' selected' : '') + '>Warning</option><option value="info"' + (severity==='info' ? ' selected' : '') + '>Info</option></select></td>' +
                '<td><input type="number" data-field="threshold" value="' + threshold + '" step="0.1" class="sm" style="width:70px"></td>' +
                '<td><input type="number" data-field="clear_threshold" value="' + clearThreshold + '" step="0.1" class="sm" style="width:70px" title="Recovery band (hysteresis): auto-resolve only below this. Blank/0 = resolve at threshold."></td>' +
                '<td><select data-field="mode" class="sm" title="static: fire at threshold. zscore: fire when the value exceeds the device baseline by K standard deviations (threshold becomes a floor)."><option value="static"' + (mode!=='zscore' ? ' selected' : '') + '>static</option><option value="zscore"' + (mode==='zscore' ? ' selected' : '') + '>zscore</option></select></td>' +
                '<td><input type="number" data-field="zscore_k" value="' + zscoreK + '" step="0.1" class="sm" style="width:55px" title="Deviation multiplier for zscore mode (blank = 3.0)"></td>' +
                '<td>' + triState('notify_email', r.notify_email) + '</td>' +
                '<td>' + triState('notify_slack', r.notify_slack) + '</td>' +
                '<td>' + triState('notify_discord', r.notify_discord) + '</td>' +
                '<td>' + triState('notify_webhook', r.notify_webhook) + '</td>' +
                '<td>' + cooldownCell + '</td>' +
            '</tr>';
        }).join('');
        tbody.innerHTML = html;
    }

    function collectRules() {
        var rows = document.querySelectorAll('#policy-rules-body tr');
        var rules = [];
        rows.forEach(function(row) {
            var type = row.dataset.alertType;
            // v48: Enabled is retired (Event Profile toggles own per-type on/off);
            // the server forces true on save regardless.
            var enabled = true;
            var severity = row.querySelector('[data-field="severity"]').value;
            var threshold = parseFloat(row.querySelector('[data-field="threshold"]').value) || 0;
            var clearThreshold = parseFloat(row.querySelector('[data-field="clear_threshold"]').value) || 0;
            var mode = row.querySelector('[data-field="mode"]').value || 'static';
            var zscoreK = parseFloat(row.querySelector('[data-field="zscore_k"]').value) || 0;
            var cooldownVal = row.querySelector('[data-field="cooldown_minutes"]').value;
            var cooldown = cooldownVal ? parseInt(cooldownVal) : null;
            // storm_sources only exists on the digest row (v0.11.46): blank =
            // inherit global (null), 0 = disable, N = per-policy override. Emitting
            // it keeps BatchUpsertAlertRules' full-replace from wiping the column.
            var stormEl = row.querySelector('[data-field="storm_sources"]');
            var stormSources = null;
            if (stormEl) {
                var sv = stormEl.value;
                stormSources = (sv === '' || sv == null) ? null : (parseInt(sv, 10) || 0);
            }

            function triVal(field) {
                var v = row.querySelector('[data-field="' + field + '"]').value;
                if (v === 'true') return true;
                if (v === 'false') return false;
                return null;
            }

            rules.push({
                alert_type: type,
                enabled: enabled,
                severity: severity,
                threshold: threshold,
                clear_threshold: clearThreshold,
                mode: mode,
                zscore_k: zscoreK,
                notify_email: triVal('notify_email'),
                notify_slack: triVal('notify_slack'),
                notify_discord: triVal('notify_discord'),
                notify_webhook: triVal('notify_webhook'),
                cooldown_minutes: cooldown,
                storm_sources: stormSources
            });
        });
        // LC-31: the server replaces the policy's ENTIRE rule set with this
        // payload, so append any existing rules whose alert_type isn't
        // rendered in the table — otherwise a UI save would delete them.
        return rules.concat(policyUnrenderedRules);
    }

    function closePolicyModal() {
        AC.closeModal('policy-modal');
    }

    var policyForm = document.getElementById('policy-form');
    if (policyForm) {
        policyForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var id = document.getElementById('policy-id').value;
            var data = {
                name: document.getElementById('policy-name').value,
                description: document.getElementById('policy-description').value,
                cooldown_minutes: parseInt(document.getElementById('policy-cooldown').value) || 5,
                is_default: document.getElementById('policy-is-default').value === 'true',
                notify_email: document.getElementById('policy-notify-email').checked,
                notify_slack: document.getElementById('policy-notify-slack').checked,
                notify_discord: document.getElementById('policy-notify-discord').checked,
                notify_webhook: document.getElementById('policy-notify-webhook').checked,
                notify_pagerduty: document.getElementById('policy-notify-pagerduty').checked,
                notify_opsgenie: document.getElementById('policy-notify-opsgenie').checked,
                notify_teams: document.getElementById('policy-notify-teams').checked,
                escalation_steps: collectEscalationSteps(),
                email_recipients: document.getElementById('policy-email-recipients').value,
                slack_webhook_url: document.getElementById('policy-slack-url').value,
                discord_webhook_url: document.getElementById('policy-discord-url').value,
                webhook_url: document.getElementById('policy-webhook-url').value,
                escalation_enabled: document.getElementById('policy-escalation-enabled').checked,
                escalation_minutes: parseInt(document.getElementById('policy-escalation-minutes').value) || 30,
                escalation_repeat: parseInt(document.getElementById('policy-escalation-repeat').value) || 3
            };

            var method = id ? 'PUT' : 'POST';
            var url = id ? (API_BASE + '/alert-policies/' + id) : (API_BASE + '/alert-policies');

            apiFetch(url, {method: method, body: data}).then(function(result) {
                var policyId = id || (result.data && result.data.id);
                if (policyId) {
                    var rules = collectRules();
                    return apiFetch(API_BASE + '/alert-policies/' + policyId + '/rules', {method: 'PUT', body: rules});
                }
            }).then(function() {
                closePolicyModal();
                loadAlertPolicies();
                AC.showSuccess(id ? 'Policy updated' : 'Policy created');
            }).catch(function(err) {
                console.error('Error saving policy:', err);
                AC.showError('Error saving policy: ' + (err.message || err));
            });
        });
    }

    function clonePolicy(id) {
        apiFetch(API_BASE + '/alert-policies/' + id + '/clone', {method: 'POST'}).then(function() {
            loadAlertPolicies();
            AC.showSuccess('Policy cloned');
        }).catch(function(e) {
            console.error('Clone failed:', e);
            AC.showError('Clone failed: ' + e.message);
        });
    }

    function deletePolicy(id) {
        AC.confirm('Delete this notification profile?', {
            title: 'Delete notification profile?',
            confirmLabel: 'Delete',
            danger: true,
        }).then(function(ok) {
            if (!ok) return;
            apiFetch(API_BASE + '/alert-policies/' + id, {method: 'DELETE'}).then(function() {
                loadAlertPolicies();
                AC.showSuccess('Policy deleted');
            }).catch(function(e) {
                console.error('Delete policy failed:', e);
                AC.showError('Delete failed: ' + e.message);
            });
        });
    }

    // ---- Maintenance Windows ----
    var currentMaintenanceWindows = [];
    var MAINT_DAY_NAMES = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
    var MAINT_DAY_LABELS = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
    // JS getDay(): 0=Sunday.
    var MAINT_DAY_INDEX = { mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6, sun: 0 };

    function maintParseDays(raw) {
        var out = {};
        String(raw || '').split(',').forEach(function(part) {
            var token = part.trim().toLowerCase();
            if (MAINT_DAY_INDEX[token] !== undefined) { out[MAINT_DAY_INDEX[token]] = true; return; }
            if (/^[1-7]$/.test(token)) { out[Number(token) % 7] = true; return; }
            if (token === '0') out[0] = true;
        });
        return out;
    }

    function maintRecurLabel(w) {
        if (!w.recurring) return 'One-off';
        var rule = String(w.recur_rule || '').toLowerCase();
        if (rule === 'daily') return 'Daily';
        if (rule === 'monthly') return 'Monthly';
        if (rule === 'weekly') {
            var selected = maintParseDays(w.recur_days);
            var labels = MAINT_DAY_NAMES.filter(function(day) {
                return selected[MAINT_DAY_INDEX[day]];
            }).map(function(day) { return MAINT_DAY_LABELS[day]; });
            return labels.length ? 'Weekly · ' + labels.join(', ') : 'Weekly';
        }
        return 'Recurring';
    }

    // Mirrors models.MaintenanceWindow.ActiveAt for the card status. The server
    // is authoritative for alert suppression; this is display only.
    function maintActiveAt(w, now) {
        var start = new Date(w.start_time);
        var end = new Date(w.end_time);
        if (!w.recurring) return now >= start && now <= end;
        var duration = end.getTime() - start.getTime();
        if (duration <= 0) return false;
        var rule = String(w.recur_rule || '').toLowerCase();
        if (rule !== 'daily' && rule !== 'weekly' && rule !== 'monthly') return false;
        var days = maintParseDays(w.recur_days);
        var lookback = Math.floor(duration / 86400000) + 1;
        for (var back = 0; back <= lookback; back++) {
            var day = new Date(now.getFullYear(), now.getMonth(), now.getDate() - back);
            var candidate = new Date(
                day.getFullYear(), day.getMonth(), day.getDate(),
                start.getHours(), start.getMinutes(), start.getSeconds(), start.getMilliseconds()
            );
            if (candidate.getTime() < start.getTime()) continue;
            if (rule === 'weekly' && !days[day.getDay()]) continue;
            if (rule === 'monthly' && day.getDate() !== start.getDate()) continue;
            if (now.getTime() >= candidate.getTime() && now.getTime() <= candidate.getTime() + duration) {
                return true;
            }
        }
        return false;
    }

    function loadMaintenance() {
        apiFetch(API_BASE + '/maintenance-windows').then(function(result) {
            if (!result) return;
            currentMaintenanceWindows = result.data || [];
            var now = new Date();
            var active = 0, scheduled = 0;
            currentMaintenanceWindows.forEach(function(w) {
                var start = new Date(w.start_time);
                if (maintActiveAt(w, now)) active++;
                else if (w.recurring || now < start) scheduled++;
            });
            document.getElementById('mw-active').textContent = active;
            document.getElementById('mw-scheduled').textContent = scheduled;
            document.getElementById('mw-total').textContent = currentMaintenanceWindows.length;
            renderMaintenanceTable(currentMaintenanceWindows);
        }).catch(function(e) { console.error('Failed to load maintenance windows:', e); });
    }

    function renderMaintenanceTable(windows) {
        var grid = document.getElementById('maintenance-grid');
        if (!grid) return;
        if (!windows.length) {
            grid.innerHTML = '<div class="col-span-full card text-center p-8 text-[#8b949e]"><div style="font-size:2rem;margin-bottom:8px;">🔧</div>No maintenance windows scheduled</div>';
            return;
        }
        // Fetch device and site names for display
        Promise.all([
            apiFetch(API_BASE + '/devices'),
            apiFetch(API_BASE + '/sites')
        ]).then(function(results) {
            var deviceMap = {};
            var siteMap = {};
            if (results[0] && results[0].data) {
                results[0].data.forEach(function(d) { deviceMap[d.id] = d.name + (d.ip_address ? ' (' + d.ip_address + ')' : ''); });
            }
            if (results[1] && results[1].data) {
                results[1].data.forEach(function(s) { siteMap[s.id] = s.name; });
            }
            var now = new Date();
            var html = windows.map(function(w) {
                var start = new Date(w.start_time);
                var status = 'Expired';
                var statusClass = 'unknown';
                if (maintActiveAt(w, now)) { status = 'Active'; statusClass = 'warning'; }
                else if (now < start) { status = 'Scheduled'; statusClass = 'info'; }
                else if (w.recurring) { status = 'Recurring'; statusClass = 'info'; }

                var scope = 'All Devices';
                if (w.device_id) scope = deviceMap[w.device_id] || ('Device #' + w.device_id);
                if (w.site_id) scope = siteMap[w.site_id] || ('Site #' + w.site_id);

                return '<div class="policy-card card" style="display:flex;flex-direction:column;justify-content:space-between;min-height:220px;padding:20px;">' +
                    '<div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px;">' +
                        '<h3 style="font-size:1.1rem;font-weight:600;color:var(--fwmon-text);margin:0;font-family:\'Outfit\',sans-serif;">' + escapeHtml(w.name) + '</h3>' +
                        '<span class="badge ' + statusClass + '">' + status + '</span>' +
                    '</div>' +
                    '<div style="font-size:0.82rem;color:var(--fwmon-text);margin-bottom:16px;">' +
                        '<span style="color:var(--fwmon-text-mute);font-size:0.72rem;text-transform:uppercase;display:block;margin-bottom:2px;">Scope</span>' +
                        '<strong>' + escapeHtml(scope) + '</strong>' +
                    '</div>' +
                    '<div style="font-size:0.78rem;color:var(--fwmon-text-dim);margin-bottom:12px;">' +
                        '<span style="color:var(--fwmon-text-mute);font-size:0.72rem;text-transform:uppercase;display:block;margin-bottom:2px;">Schedule</span>' +
                        '<strong>' + escapeHtml(maintRecurLabel(w)) + '</strong>' +
                    '</div>' +
                    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.04);border-radius:8px;padding:10px;">' +
                        '<div>' +
                            '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;display:block;margin-bottom:2px;">Start</span>' +
                            '<span style="font-size:0.78rem;font-weight:500;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + formatDate(w.start_time) + '</span>' +
                        '</div>' +
                        '<div>' +
                            '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;display:block;margin-bottom:2px;">End</span>' +
                            '<span style="font-size:0.78rem;font-weight:500;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + formatDate(w.end_time) + '</span>' +
                        '</div>' +
                    '</div>' +
                    '<div style="display:flex;justify-content:flex-end;gap:8px;border-top:1px solid rgba(255,255,255,0.05);padding-top:14px;">' +
                        '<button class="btn secondary sm" data-action="edit-maint" data-min-role="operator" data-id="' + w.id + '">Edit</button>' +
                        '<button class="btn secondary sm" data-action="delete-maint" data-min-role="operator" data-id="' + w.id + '">Delete</button>' +
                    '</div>' +
                '</div>';
            }).join('');
            grid.innerHTML = html;
        }).catch(function() {
            var now = new Date();
            var html = windows.map(function(w) {
                var start = new Date(w.start_time);
                var status = 'Expired';
                var statusClass = 'unknown';
                if (maintActiveAt(w, now)) { status = 'Active'; statusClass = 'warning'; }
                else if (now < start) { status = 'Scheduled'; statusClass = 'info'; }
                else if (w.recurring) { status = 'Recurring'; statusClass = 'info'; }
                var scope = 'All Devices';
                if (w.device_id) scope = 'Device #' + w.device_id;
                if (w.site_id) scope = 'Site #' + w.site_id;

                return '<div class="policy-card card" style="display:flex;flex-direction:column;justify-content:space-between;min-height:220px;padding:20px;">' +
                    '<div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px;">' +
                        '<h3 style="font-size:1.1rem;font-weight:600;color:var(--fwmon-text);margin:0;font-family:\'Outfit\',sans-serif;">' + escapeHtml(w.name) + '</h3>' +
                        '<span class="badge ' + statusClass + '">' + status + '</span>' +
                    '</div>' +
                    '<div style="font-size:0.82rem;color:var(--fwmon-text);margin-bottom:16px;">' +
                        '<span style="color:var(--fwmon-text-mute);font-size:0.72rem;text-transform:uppercase;display:block;margin-bottom:2px;">Scope</span>' +
                        '<strong>' + escapeHtml(scope) + '</strong>' +
                    '</div>' +
                    '<div style="font-size:0.78rem;color:var(--fwmon-text-dim);margin-bottom:12px;">' +
                        '<span style="color:var(--fwmon-text-mute);font-size:0.72rem;text-transform:uppercase;display:block;margin-bottom:2px;">Schedule</span>' +
                        '<strong>' + escapeHtml(maintRecurLabel(w)) + '</strong>' +
                    '</div>' +
                    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px;background:rgba(255,255,255,0.02);border:1px solid rgba(255,255,255,0.04);border-radius:8px;padding:10px;">' +
                        '<div>' +
                            '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;display:block;margin-bottom:2px;">Start</span>' +
                            '<span style="font-size:0.78rem;font-weight:500;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + formatDate(w.start_time) + '</span>' +
                        '</div>' +
                        '<div>' +
                            '<span style="font-size:0.65rem;text-transform:uppercase;color:var(--fwmon-text-mute);letter-spacing:0.5px;display:block;margin-bottom:2px;">End</span>' +
                            '<span style="font-size:0.78rem;font-weight:500;color:var(--fwmon-text);font-family:var(--fwmon-font-mono);">' + formatDate(w.end_time) + '</span>' +
                        '</div>' +
                    '</div>' +
                    '<div style="display:flex;justify-content:flex-end;gap:8px;border-top:1px solid rgba(255,255,255,0.05);padding-top:14px;">' +
                        '<button class="btn secondary sm" data-action="edit-maint" data-min-role="operator" data-id="' + w.id + '">Edit</button>' +
                        '<button class="btn secondary sm" data-action="delete-maint" data-min-role="operator" data-id="' + w.id + '">Delete</button>' +
                    '</div>' +
                '</div>';
            }).join('');
            grid.innerHTML = html;
        });
    }

    // toDatetimeLocal converts a Date or an ISO timestamp string (the server
    // marshals StartTime/EndTime as RFC3339 UTC, e.g. "2026-07-04T20:00:00Z")
    // to the local wall-clock "YYYY-MM-DDTHH:MM" format that
    // <input type="datetime-local"> expects. BOTH the create-defaults and the
    // edit-prefill paths must use this helper: the edit path used to slice
    // the UTC ISO string straight into the input, which the browser then
    // re-interpreted as LOCAL time on save (new Date(value).toISOString()),
    // shifting the window by the timezone offset on every edit (LC-34).
    function toDatetimeLocal(d) {
        var dt = (d instanceof Date) ? d : new Date(d);
        return new Date(dt.getTime() - dt.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    }

    function maintToggleRecur() {
        var box = document.getElementById('maint-recurring');
        if (!box) return;
        var rule = document.getElementById('maint-recur-rule').value;
        document.getElementById('maint-rrule-row').style.display = box.checked ? '' : 'none';
        document.getElementById('maint-days-row').style.display = box.checked && rule === 'weekly' ? '' : 'none';
        document.getElementById('maint-recur-hint').style.display = box.checked ? '' : 'none';
    }

    function showMaintModal(id) {
        AC.openModal('maint-modal');
        document.getElementById('maint-modal-title').textContent = id ? 'Edit Maintenance Window' : 'Create Maintenance Window';
        document.getElementById('maint-form').reset();
        document.getElementById('maint-id').value = '';
        document.getElementById('maint-suppress-all').checked = true;
        document.getElementById('maint-recurring').checked = false;
        document.getElementById('maint-recur-rule').value = 'weekly';
        Array.prototype.forEach.call(document.querySelectorAll('.maint-day'), function(cb) { cb.checked = false; });
        maintToggleRecur();
        document.getElementById('maint-alert-types-row').style.display = 'none';
        document.getElementById('maint-scope-device').style.display = 'none';
        document.getElementById('maint-scope-site').style.display = 'none';

        // Pre-fill datetime defaults: start=now, end=now+2h
        var now = new Date();
        var end = new Date(now.getTime() + 2 * 60 * 60 * 1000);
        document.getElementById('maint-start').value = toDatetimeLocal(now);
        document.getElementById('maint-end').value = toDatetimeLocal(end);

        // Populate device select from API (not currentDevices which may be empty)
        var devSelect = document.getElementById('maint-device-id');
        var siteSelect = document.getElementById('maint-site-id');
        var editing = id ? currentMaintenanceWindows.find(function(x) { return x.id === id; }) : null;
        apiFetch(API_BASE + '/devices').then(function(r) {
            if (r && r.data) {
                // New windows target active devices; a window already bound to a
                // retired device keeps showing it (labelled as retired).
                var pickable = r.data.filter(function(d) {
                    return !isRetiredDevice(d) || (editing && Number(editing.device_id) === Number(d.id));
                });
                devSelect.innerHTML = '<option value="">Select Device</option>' + pickable.map(function(d) {
                    var label = escapeHtml(AC.deviceOptionLabel(d));
                    if (d.ip_address) label += ' (' + escapeHtml(d.ip_address) + ')';
                    return '<option value="' + d.id + '">' + label + '</option>';
                }).join('');
                // Re-apply device selection for edit mode
                if (editing && editing.device_id) devSelect.value = editing.device_id;
            }
        });
        apiFetch(API_BASE + '/sites').then(function(r) {
            if (r && r.data) {
                siteSelect.innerHTML = '<option value="">Select Site</option>' + r.data.map(function(s) {
                    var label = escapeHtml(s.name);
                    if (s.region) label += ' (' + escapeHtml(s.region) + ')';
                    return '<option value="' + s.id + '">' + label + '</option>';
                }).join('');
                // Re-apply site selection for edit mode
                if (id) {
                    var w = currentMaintenanceWindows.find(function(x) { return x.id === id; });
                    if (w && w.site_id) siteSelect.value = w.site_id;
                }
            }
        });

        if (id) {
            var w = currentMaintenanceWindows.find(function(x) { return x.id === id; });
            if (!w) return;
            document.getElementById('maint-id').value = w.id;
            document.getElementById('maint-name').value = w.name;
            document.getElementById('maint-suppress-all').checked = w.suppress_all;
            if (!w.suppress_all) {
                document.getElementById('maint-alert-types-row').style.display = '';
                document.getElementById('maint-alert-types').value = w.alert_types || '';
            }
            document.getElementById('maint-notes').value = w.notes || '';
            // LC-34: convert the UTC ISO string to local wall time — slicing
            // it raw shifted the window by the TZ offset on every edit+save.
            if (w.start_time) document.getElementById('maint-start').value = toDatetimeLocal(w.start_time);
            if (w.end_time) document.getElementById('maint-end').value = toDatetimeLocal(w.end_time);
            document.getElementById('maint-recurring').checked = !!w.recurring;
            document.getElementById('maint-recur-rule').value = w.recur_rule || 'weekly';
            var selectedDays = maintParseDays(w.recur_days);
            Array.prototype.forEach.call(document.querySelectorAll('.maint-day'), function(cb) {
                cb.checked = !!selectedDays[MAINT_DAY_INDEX[cb.value]];
            });
            maintToggleRecur();
            var scopeVal = 'all';
            if (w.device_id) {
                scopeVal = 'device';
                document.getElementById('maint-scope-device').style.display = '';
            } else if (w.site_id) {
                scopeVal = 'site';
                document.getElementById('maint-scope-site').style.display = '';
            }
            // Set scope toggle radio
            var scopeRadio = document.querySelector('input[name="maint-scope"][value="' + scopeVal + '"]');
            if (scopeRadio) scopeRadio.checked = true;
        }
    }

    function closeMaintModal() {
        AC.closeModal('maint-modal');
    }

    // Toggle scope fields (radio buttons)
    var maintScopeToggle = document.getElementById('maint-scope-toggle');
    if (maintScopeToggle) {
        maintScopeToggle.addEventListener('change', function(e) {
            if (e.target.name !== 'maint-scope') return;
            document.getElementById('maint-scope-device').style.display = e.target.value === 'device' ? '' : 'none';
            document.getElementById('maint-scope-site').style.display = e.target.value === 'site' ? '' : 'none';
        });
    }

    var maintSuppressAll = document.getElementById('maint-suppress-all');
    if (maintSuppressAll) {
        maintSuppressAll.addEventListener('change', function() {
            document.getElementById('maint-alert-types-row').style.display = this.checked ? 'none' : '';
        });
    }

    var maintRecurring = document.getElementById('maint-recurring');
    if (maintRecurring) maintRecurring.addEventListener('change', maintToggleRecur);
    var maintRecurRule = document.getElementById('maint-recur-rule');
    if (maintRecurRule) maintRecurRule.addEventListener('change', maintToggleRecur);

    var maintForm = document.getElementById('maint-form');
    if (maintForm) {
        maintForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var id = document.getElementById('maint-id').value;
            var scopeRadio = document.querySelector('input[name="maint-scope"]:checked');
            var scope = scopeRadio ? scopeRadio.value : 'all';
            var recurring = document.getElementById('maint-recurring').checked;
            var recurRule = recurring ? document.getElementById('maint-recur-rule').value : '';
            var recurDays = '';
            if (recurring && recurRule === 'weekly') {
                recurDays = Array.prototype.filter.call(
                    document.querySelectorAll('.maint-day'),
                    function(cb) { return cb.checked; }
                ).map(function(cb) { return cb.value; }).join(',');
                if (!recurDays) {
                    AC.showError('Select at least one weekday for a weekly window');
                    return;
                }
            }
            var data = {
                name: document.getElementById('maint-name').value,
                start_time: new Date(document.getElementById('maint-start').value).toISOString(),
                end_time: new Date(document.getElementById('maint-end').value).toISOString(),
                suppress_all: document.getElementById('maint-suppress-all').checked,
                alert_types: document.getElementById('maint-alert-types').value,
                notes: document.getElementById('maint-notes').value,
                recurring: recurring,
                recur_rule: recurRule,
                recur_days: recurDays
            };
            if (scope === 'device') data.device_id = parseInt(document.getElementById('maint-device-id').value) || null;
            if (scope === 'site') data.site_id = parseInt(document.getElementById('maint-site-id').value) || null;

            var method = id ? 'PUT' : 'POST';
            var url = id ? (API_BASE + '/maintenance-windows/' + id) : (API_BASE + '/maintenance-windows');

            apiFetch(url, {method: method, body: data}).then(function() {
                closeMaintModal();
                loadMaintenance();
                AC.showSuccess(id ? 'Maintenance window updated' : 'Maintenance window created');
            }).catch(function(err) {
                console.error('Error saving maintenance window:', err);
                AC.showError('Error: ' + (err.message || err));
            });
        });
    }

    function deleteMaintWindow(id) {
        AC.confirm('Delete this maintenance window?', {
            title: 'Delete maintenance window?',
            confirmLabel: 'Delete',
            danger: true,
        }).then(function(ok) {
            if (!ok) return;
            apiFetch(API_BASE + '/maintenance-windows/' + id, {method: 'DELETE'}).then(function() {
                loadMaintenance();
                AC.showSuccess('Maintenance window deleted');
            }).catch(function(e) {
                console.error('Delete maintenance window failed:', e);
                AC.showError('Delete failed: ' + e.message);
            });
        });
    }

    // ---- Device Alert Config Modal ----
    function showDeviceAlertModal(deviceId) {
        var device = currentDevices.find(function(d) { return d.id === deviceId; });
        var title = device ? 'Alert Configuration: ' + device.name : 'Device Alert Configuration';
        document.getElementById('device-alert-modal-title').textContent = title;
        document.getElementById('device-alert-device-id').value = deviceId;

        // Reset form
        document.getElementById('device-alert-enabled').checked = true;
        document.getElementById('device-alert-cpu').value = '';
        document.getElementById('device-alert-memory').value = '';
        document.getElementById('device-alert-disk').value = '';
        document.getElementById('device-alert-sessions').value = '';
        document.getElementById('device-alert-cooldown').value = '';

        // Load policies for dropdown
        var policySelect = document.getElementById('device-alert-policy');
        policySelect.innerHTML = '<option value="">— Inherit from site/global —</option>';
        var epSelect = document.getElementById('device-event-profile');
        if (epSelect) epSelect.innerHTML = '<option value="">— Inherit from site / Default —</option>';

        Promise.all([
            apiFetch(API_BASE + '/devices/' + deviceId + '/alert-config'),
            apiFetch(API_BASE + '/alert-policies'),
            apiFetch(API_BASE + '/event-rule-profiles').catch(function() { return { data: [] }; })
        ]).then(function(results) {
            var configResp = results[0];
            var policiesResp = results[1];
            var profilesResp = results[2];

            // Populate policy dropdown
            if (policiesResp && policiesResp.data) {
                policiesResp.data.forEach(function(p) {
                    var opt = document.createElement('option');
                    opt.value = p.id;
                    opt.textContent = p.name;
                    policySelect.appendChild(opt);
                });
            }
            // Populate event profile dropdown (v48) — Default is the implicit
            // fallback, so only non-default profiles are explicit choices.
            if (epSelect && profilesResp && profilesResp.data) {
                profilesResp.data.forEach(function(p) {
                    if (p.is_default) return;
                    var opt = document.createElement('option');
                    opt.value = p.id;
                    opt.textContent = p.name;
                    epSelect.appendChild(opt);
                });
            }

            // Populate config values
            if (configResp && configResp.data) {
                var cfg = configResp.data;
                document.getElementById('device-alert-enabled').checked = cfg.alerts_enabled !== false;
                if (cfg.policy_id) policySelect.value = cfg.policy_id;
                if (epSelect && cfg.event_profile_id) epSelect.value = cfg.event_profile_id;
                if (cfg.cpu_threshold) document.getElementById('device-alert-cpu').value = cfg.cpu_threshold;
                if (cfg.memory_threshold) document.getElementById('device-alert-memory').value = cfg.memory_threshold;
                if (cfg.disk_threshold) document.getElementById('device-alert-disk').value = cfg.disk_threshold;
                if (cfg.session_threshold) document.getElementById('device-alert-sessions').value = cfg.session_threshold;
                if (cfg.cooldown_minutes) document.getElementById('device-alert-cooldown').value = cfg.cooldown_minutes;
            }

            AC.openModal('device-alert-modal');

            // Phase 5a: show where each threshold's fired value comes from
            // (inherited / overridden here / set by rule).
            AC.renderAlertInheritanceHints({ deviceId: deviceId }, 'device', {
                CPU_HIGH: 'device-eff-cpu', MEMORY_HIGH: 'device-eff-memory',
                DISK_HIGH: 'device-eff-disk', SESSIONS_HIGH: 'device-eff-sessions'
            });
        }).catch(function(e) {
            console.error('Failed to load alert config:', e);
            AC.showError('Failed to load alert config: ' + e.message);
        });
    }

    function closeDeviceAlertModal() {
        AC.closeModal('device-alert-modal');
    }

    function resetDeviceAlertConfig() {
        var deviceId = document.getElementById('device-alert-device-id').value;
        if (!deviceId) return;
        AC.confirm('Reset alert configuration to defaults? This removes all overrides for this device.', {
            title: 'Reset alert config?',
            confirmLabel: 'Reset',
            danger: true,
        }).then(function(ok) {
            if (!ok) return;
            apiFetch(API_BASE + '/devices/' + deviceId + '/alert-config', { method: 'DELETE' }).then(function() {
                closeDeviceAlertModal();
                loadDevices();
                AC.showSuccess('Alert config reset to defaults');
            }).catch(function(e) {
                console.error('Reset alert config failed:', e);
                AC.showError('Reset failed: ' + e.message);
            });
        });
    }

    var deviceAlertForm = document.getElementById('device-alert-form');
    if (deviceAlertForm) {
        deviceAlertForm.addEventListener('submit', function(e) {
            e.preventDefault();
            var deviceId = document.getElementById('device-alert-device-id').value;
            if (!deviceId) return;

            var data = {
                device_id: parseInt(deviceId),
                alerts_enabled: document.getElementById('device-alert-enabled').checked
            };

            var policyVal = document.getElementById('device-alert-policy').value;
            if (policyVal) data.policy_id = parseInt(policyVal);
            else data.policy_id = null;

            var cpu = document.getElementById('device-alert-cpu').value;
            var mem = document.getElementById('device-alert-memory').value;
            var disk = document.getElementById('device-alert-disk').value;
            var sess = document.getElementById('device-alert-sessions').value;
            var cool = document.getElementById('device-alert-cooldown').value;

            data.cpu_threshold = cpu !== '' ? parseFloat(cpu) : 0;
            data.memory_threshold = mem !== '' ? parseFloat(mem) : 0;
            data.disk_threshold = disk !== '' ? parseFloat(disk) : 0;
            data.session_threshold = sess !== '' ? parseInt(sess) : 0;
            data.cooldown_minutes = cool !== '' ? parseInt(cool) : 0;

            // v48: the Event Profile assignment rides its own column-targeted
            // endpoint (the alert-config PUT preserves it on omit).
            var epSel = document.getElementById('device-event-profile');
            var epBody = { profile_id: (epSel && epSel.value) ? parseInt(epSel.value, 10) : null };

            apiFetch(API_BASE + '/devices/' + deviceId + '/alert-config', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            }).then(function() {
                // No inner .catch: a swallowed failure here would let the chain
                // fall through to the success toast (which REPLACES the error
                // toast) — the operator would see "saved" for an assignment
                // that never landed. Let the outer catch report it.
                return apiFetch(API_BASE + '/devices/' + deviceId + '/event-profile', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(epBody)
                });
            }).then(function() {
                closeDeviceAlertModal();
                loadDevices();
                AC.showSuccess('Alert config saved');
            }).catch(function(err) {
                console.error('Error saving alert config:', err);
                AC.showError('Error saving alert config: ' + err.message);
            });
        });
    }

    // ---- Event Delegation (click) ----
    AC.delegateEvent('click', {
        'show-device-modal': function() { showDeviceModal(); },
        'show-connection-modal': function(el) { showConnectionModal(el && el.dataset.id ? parseInt(el.dataset.id) : null); },
        'edit-connection': function(el) { showConnectionModal(parseInt(el.dataset.id)); },
        'load-syslog': function() { loadSyslog(); },
        // LC-49: the legacy 'set-flow-range' / 'load-flows' / 'load-more-flows'
        // handlers were removed with the dead pre-v0.10.211 flows fallback.
        // Nothing in admin.html emits the first two, and FwmonFlows
        // (admin-flows.js) binds the #flows-load-more button directly.
        'load-alerts': function() { loadAlerts(); },
        'prev-alerts': function() { prevAlerts(); },
        'next-alerts': function() { nextAlerts(); },
        'load-traps': function() { loadTraps(); },
        'load-more-traps': function() { loadMoreTraps(); },
        'prev-syslog': function() { prevSyslog(); },
        'next-syslog': function() { nextSyslog(); },
        'prev-audit': function() { prevAudit(); },
        'next-audit': function() { nextAudit(); },
        'refresh-audit': function() { loadAuditLogs(); },
        'close-audit-detail': function() { closeAuditDetail(); },
        'change-password': function() { changePassword(); },
        'esc-add-step': function() { addEscalationStepRow({}); },
        'esc-del-step': function(el) { el.closest('.esc-step-row').remove(); },
        'save-settings': function() { saveSettings(); },
        'discard-settings': function() { if (window.FwmonSettingsUI) FwmonSettingsUI.discard(); },
        'flow-reapply': function() { reapplyFlowClassification(); },
        'archive-refresh': function() { renderArchiveStatus(); },
        'archive-reset-chunk': function(el) { resetArchiveChunk(parseInt(el.dataset.id, 10)); },
        'archive-reengage': function(el) { reengageArchiveGate(el.dataset.stream); },
        // The health card's fix buttons (v0.11.317): jump to a section of
        // the card, open a setting, or run Test connection with the
        // settings shown in Raw Archive Settings, including unsaved edits.
        'archive-jump': function(el) {
            var t = document.getElementById(el.dataset.target);
            if (t) t.scrollIntoView({ behavior: 'smooth', block: 'start' });
        },
        'archive-open-settings': function(el) { if (window.FwmonArchiveSettings) FwmonArchiveSettings.focusField(el.dataset.key || ''); },
        'archive-test-connection': function() {
            if (window.FwmonArchiveSettings) FwmonArchiveSettings.test();
            else AC.showError('Raw Archive Settings are not available on this page');
        },
        'test-email': function() { testEmail(); },
        'test-webhook': function(el) { testWebhook(el.dataset.type); },
        'close-device-modal': function() { closeDeviceModal(); },
        'reveal-device-secret': function(el) { openRevealSecret(el.dataset.field, el.dataset.target); },
        'close-reveal-secret-modal': function() { AC.closeModal('reveal-secret-modal'); },
        'device-alert-config': function(el) { showDeviceAlertModal(parseInt(el.dataset.id)); },
        'close-device-alert-modal': function() { closeDeviceAlertModal(); },
        'reset-device-alert-config': function() { resetDeviceAlertConfig(); },
        'test-device-connection': function(el) { testDeviceConnection(el); },
        'close-connection-modal': function() { closeConnectionModal(); },
        'edit-device': function(el) { editDevice(parseInt(el.dataset.id)); },
        'retire-device': function(el) { retireDevice(parseInt(el.dataset.id)); },
        'restore-device': function(el) { restoreDevice(parseInt(el.dataset.id)); },
        'purge-device': function(el) { openPurgeDeviceRow(parseInt(el.dataset.id)); },
        'purge-cancel': function(el) { cancelPurgeRow(parseInt(el.dataset.id)); },
        'close-purge-device-modal': function() { AC.closePurgeDevice(); },
        'filter-devices': function(el) { filterDevices(el.dataset.filter); },
        'toggle-public-visible': function(el) {
            var id = parseInt(el.dataset.id);
            var checked = el.checked;
            apiFetch(API_BASE + '/devices/' + id, {
                method: 'PUT',
                body: { public_visible: checked }
            }).then(function() {
                AC.showSuccess('Public visibility updated');
            }).catch(function() {
                el.checked = !checked;
                AC.showError('Failed to update public visibility');
            });
        },
        'delete-connection': function(el) { deleteConnection(parseInt(el.dataset.id)); },
        'show-ack-modal':  function(el) { showAckModal(parseInt(el.dataset.id)); },
        'close-ack-modal': function() { closeAckModal(); },
        // Snooze handlers (v0.10.218, bundle G2).
        'snooze-alert':    function(el) { showSnoozePrompt(parseInt(el.dataset.id)); },
        'unsnooze-alert':  function(el) { unsnoozeAlert(parseInt(el.dataset.id)); },
        // Create Event Rule from this alert (v0.11.88).
        'suppress-with-rule':  function(el) { createRuleFromAlert(parseInt(el.dataset.id), 'suppress'); },
        'customize-with-rule': function(el) { createRuleFromAlert(parseInt(el.dataset.id), 'customize'); },
        // Suppress a source → temporary flow_security Event Rule (v0.11.93).
        'suppress-source':     function(el) { suppressSource(parseInt(el.dataset.id), el.dataset.src || '', el.dataset.digest === '1'); },
        'show-policy-modal': function() { showPolicyModal(); },
        'close-policy-modal': function() { closePolicyModal(); },
        'edit-policy': function(el) { showPolicyModal(parseInt(el.dataset.id)); },
        'clone-policy': function(el) { clonePolicy(parseInt(el.dataset.id)); },
        'delete-policy': function(el) { deletePolicy(parseInt(el.dataset.id)); },
        'show-maint-modal': function() { showMaintModal(); },
        'close-maint-modal': function() { closeMaintModal(); },
        'edit-maint': function(el) { showMaintModal(parseInt(el.dataset.id)); },
        'delete-maint': function(el) { deleteMaintWindow(parseInt(el.dataset.id)); },
        'toggle-expand': function(el) { el.classList.toggle('expanded'); },
        'close-syslog-detail': function() { closeSyslogDetail(); },
        'close-alert-detail': function() { closeAlertDetail(); },
        // Incident chip → detail modal (LC-35).
        'show-incident': function(el) { showIncidentDetail(parseInt(el.dataset.id)); },
        'close-incident-detail': function() { closeIncidentDetail(); },
        'toggle-alert-selection': function(el) {
            var id = el.dataset.id;
            if (el.checked) alertSelection[id] = true;
            else delete alertSelection[id];
            updateAlertBulkToolbar();
        },
        'toggle-page-selection': function(el) {
            var rowBoxes = document.querySelectorAll('#alerts-full-table tbody input[data-action="toggle-alert-selection"]');
            rowBoxes.forEach(function(b) {
                b.checked = el.checked;
                if (el.checked) alertSelection[b.dataset.id] = true;
                else delete alertSelection[b.dataset.id];
            });
            updateAlertBulkToolbar();
        },
        'clear-alert-selection': function() {
            var rowBoxes = document.querySelectorAll('#alerts-full-table tbody input[data-action="toggle-alert-selection"]');
            rowBoxes.forEach(function(b) { b.checked = false; });
            clearAlertSelection();
        },
        'bulk-ack-alerts': function() { bulkAckSelected(); },
        'close-bulk-ack': function() { AC.closeModal('alerts-bulk-ack-modal'); },
        'confirm-bulk-ack': function() { confirmBulkAck(); },
        'select-all-matching': function(el, e) {
            if (e && e.preventDefault) e.preventDefault();
            enableSelectAllMatching();
        },
        'cancel-select-all-matching': function(el, e) {
            if (e && e.preventDefault) e.preventDefault();
            cancelSelectAllMatching();
        }
    });

    // Click on syslog row to show detail
    document.addEventListener('click', function(e) {
        // Ignore clicks on form controls or data-action elements — they have
        // their own handlers (selection checkboxes, ack button, etc.). Also
        // skip <a> clicks (v0.10.215, bundle E2): syslog/alert rows now
        // contain inline filter-links, and we don't want clicking those
        // links to *also* open the row detail modal.
        if (e.target.closest('a, input, button, select, textarea, [data-action]')) return;
        var row = e.target.closest('.syslog-row');
        if (row) { showSyslogDetail(parseInt(row.dataset.id)); return; }
        var row2 = e.target.closest('.alert-row');
        if (row2) { showAlertDetail(parseInt(row2.dataset.id)); return; }
        var cell = e.target.closest('.expandable-msg');
        if (cell && cell.classList.contains('expanded')) { cell.classList.remove('expanded'); return; }
        if (cell) { cell.classList.add('expanded'); }
    });

    // Deep-link support: /admin/#alert/<id> opens that alert's detail modal. This
    // is the target of the "View alert" links embedded in notifications
    // (PUBLIC_BASE_URL/admin/#alert/<id>). The app doesn't use the hash for tab
    // routing, so this can't collide.
    function handleAlertHashRoute() {
        var m = (window.location.hash || '').match(/^#alert\/(\d+)$/);
        if (m) { showAlertDetail(parseInt(m[1], 10)); }
    }
    window.addEventListener('hashchange', handleAlertHashRoute);
    // Defer the initial check so the app (and CSRF token) has settled.
    setTimeout(handleAlertHashRoute, 400);

    // (LC-49: the legacy '.conv-row' click-to-filter handler was removed —
    // admin-flows.js renders conversation rows as '.fwmon-clickable' and binds
    // its own delegation on #flows-conversations-table.)

    // ---- Init ----
    // v0.10.212 (bundle A2) — wire range pills + auto-apply + URL state for
    // the three analytics tabs. These helpers are idempotent (FwmonControls
    // primitives guard with one-shot binding flags), so calling them on
    // every tab activation is cheap. The first call hydrates the page state
    // from the URL; subsequent calls only paint the chip strip.
    function wireSyslogAnalyticsPage() {
        if (!window.FwmonControls) return;
        if (analyticsPages.syslog) {
            analyticsPages.syslog.refresh();
            return;
        }
        analyticsPages.syslog = FwmonControls.attachAnalyticsPage({
            page: 'syslog',
            rangePillsId: 'syslog-range-pills',
            chipsId: 'syslog-active-chips',
            defaults: { hours: 24, device_id: '', probe_id: '', severity: '', search: '' },
            inputs: [
                { id: 'syslog-filter-search', stateKey: 'search', chipKey: 'search' }
            ],
            selects: [
                { id: 'syslog-filter-device',   stateKey: 'device_id', chipKey: 'device',
                  chipLabel: function(v) { return deviceLabel(v); } },
                { id: 'syslog-filter-probe',    stateKey: 'probe_id',  chipKey: 'probe',
                  chipLabel: function(v) { return probeLabel(v); } },
                { id: 'syslog-filter-severity', stateKey: 'severity',  chipKey: 'sev' }
            ],
            onChange: function(state, prev) { loadSyslog({ prev: prev, state: state }); }
        });
    }

    function wireAlertsAnalyticsPage() {
        if (!window.FwmonControls) return;
        if (analyticsPages.alerts) {
            analyticsPages.alerts.refresh();
            return;
        }
        analyticsPages.alerts = FwmonControls.attachAnalyticsPage({
            page: 'alerts',
            rangePillsId: 'alerts-range-pills',
            chipsId: 'alerts-active-chips',
            defaults: { hours: 24, device_id: '', site_id: '', alert_type: '', severity: '', acknowledged: '' },
            inputs: [],
            selects: [
                { id: 'alerts-filter-device',   stateKey: 'device_id',    chipKey: 'device',
                  chipLabel: function(v) { return deviceLabel(v); } },
                { id: 'alerts-filter-site',     stateKey: 'site_id',      chipKey: 'site',
                  chipLabel: function(v) { return siteLabel(v); } },
                { id: 'alerts-filter-type',     stateKey: 'alert_type',   chipKey: 'type' },
                { id: 'alerts-filter-severity', stateKey: 'severity',     chipKey: 'sev' },
                { id: 'alerts-filter-ack',      stateKey: 'acknowledged', chipKey: 'ack',
                  chipLabel: function(v) { return v === 'false' ? 'Unacknowledged' : (v === 'true' ? 'Acknowledged' : v); } }
            ],
            onChange: function(state, prev) { loadAlerts({ prev: prev, state: state }); }
        });
    }

    function wireTrapsAnalyticsPage() {
        if (!window.FwmonControls) return;
        if (analyticsPages.traps) {
            analyticsPages.traps.refresh();
            return;
        }
        analyticsPages.traps = FwmonControls.attachAnalyticsPage({
            page: 'traps',
            rangePillsId: 'traps-range-pills',
            chipsId: 'traps-active-chips',
            defaults: { hours: 24, severity: '', trap_type: '' },
            inputs: [],
            selects: [
                { id: 'traps-filter-severity', stateKey: 'severity',  chipKey: 'sev' },
                { id: 'traps-filter-type',     stateKey: 'trap_type', chipKey: 'type' }
            ],
            onChange: function(state, prev) { loadTraps({ prev: prev, state: state }); }
        });
    }

    // deviceLabel / probeLabel — used by the analytics-page chip formatter
    // to render `device: prod-edge-01` instead of `device: 42`.
    function deviceLabel(id) {
        for (var i = 0; i < currentDevices.length; i++) {
            if (String(currentDevices[i].id) === String(id)) return currentDevices[i].name || ('dev:' + id);
        }
        return 'dev:' + id;
    }
    function siteLabel(id) {
        if (String(id) === 'unassigned') return 'Unassigned';
        for (var i = 0; i < currentSites.length; i++) {
            if (String(currentSites[i].id) === String(id)) return currentSites[i].name || ('site:' + id);
        }
        return 'site:' + id;
    }
    function probeLabel(id) {
        for (var i = 0; i < currentProbes.length; i++) {
            if (String(currentProbes[i].id) === String(id)) return currentProbes[i].name || ('probe:' + id);
        }
        return 'probe:' + id;
    }

    // SPA-aware filter-link interceptor (v0.10.219, bundle H2).
    //
    // Bundles E and G added filter-links like /admin/alerts?device_id=42
    // throughout the admin (alert detail modal, noisy-device leaderboard,
    // device-detail "view all" link, etc). Clicking those links from
    // inside the SPA used to do a full page reload — visible flash, lost
    // scroll position, every chart re-initialised. This handler catches
    // those clicks and applies the new filter via history.pushState +
    // the analytics-page reseedFromURL helper added in H2.
    //
    // Only same-origin /admin/* links are intercepted. Modifier-key
    // clicks (Ctrl/Cmd-click for new tab, Shift-click for new window,
    // middle-click via the button check) bypass the handler so the
    // browser keeps its native open-in-new-tab affordance — which is
    // critical for the multi-tab triage flow.
    // ONLY the tabs that actually exist as `page-<name>` divs inside admin.html
    // (and have a loadPageData() case) belong here. Probes, Sites and IRC are
    // STANDALONE HTML documents (probes.html, sites.html, irc.html) — they do
    // not load admin-main.js and have no page div here. Listing them caused the
    // click interceptor below to
    // preventDefault() the real navigation and call loadPageData() with no
    // matching case, so the page went blank until a manual refresh did the true
    // full-page navigation. Keep this set in sync with the page divs + the
    // loadPageData() switch.
    var SPA_PAGES = { dashboard:1, devices:1, connections:1,
        settings:1, reports:1, syslog:1, flows:1, noc:1, alerts:1, traps:1,
        events:1,
        alerting:1, 'alert-policies':1, 'event-rules':1, ipsec:1, maintenance:1, audit:1, 'threat-intel':1,
        probes:1, sites:1, irc:1 };

    document.addEventListener('click', function(ev) {
        if (ev.button !== 0) return;                        // not a primary click
        if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
        var a = ev.target && ev.target.closest && ev.target.closest('a[href]');
        if (!a) return;
        if (a.target && a.target !== '' && a.target !== '_self') return;
        // Same-origin admin route?
        var href = a.getAttribute('href') || '';
        if (!href || href[0] === '#') return;
        var url;
        try { url = new URL(href, window.location.href); } catch (e) { return; }
        if (url.origin !== window.location.origin) return;
        // Filter to admin page navigations; skip admin API and non-admin
        // URLs. Earlier code had a precedence bug —
        //   if (!url.pathname.indexOf('/admin/api/') === 0 && ...)
        // evaluates as (!indexOf) === 0, which is always false, so the
        // early return never fired. Fixed in v0.10.225.
        if (url.pathname.indexOf('/admin/') !== 0) return;       // not an admin page
        if (url.pathname.indexOf('/admin/api/') === 0) return;   // admin API call, not a page
        // Split off the segments under /admin/. If there's more than one
        // segment (e.g. /admin/devices/123, /admin/connections/42), this
        // is a DETAIL page served from a separate HTML document
        // (device-detail.html, connection-detail.html — see cmd/api/main.go
        // routes 409-414). Earlier code only checked the FIRST segment
        // against SPA_PAGES, so /admin/devices/123 matched 'devices', the
        // interceptor preventDefault()'d the click, pushed the URL onto
        // history, and called loadPageData('devices') — which reloads the
        // devices LIST. URL bar said /admin/devices/123, page showed the
        // list. That was the reported bug. Fix: bail out the moment we
        // see a deep path so the browser navigates natively.
        var pathSegs = url.pathname.replace(/^\/admin\/?/, '').replace(/\/$/, '').split('/').filter(Boolean);
        if (pathSegs.length > 1) return;
        var seg = pathSegs[0] || '';
        if (!SPA_PAGES[seg || 'dashboard']) return;

        ev.preventDefault();
        var page = seg || 'dashboard';
        // Push the new URL so future refresh / back-button preserves the
        // filter exactly.
        history.pushState(null, '', url.pathname + url.search);

        // If already on the target page, just re-seed filters in place.
        var currentActive = document.querySelector('.page.active');
        var alreadyOnPage = currentActive && currentActive.id === ('page-' + page);
        if (alreadyOnPage) {
            // The analytics-page handles (when present) own URL state for
            // syslog / alerts / traps. Re-seed from URL and let them
            // refresh the data + chips.
            if (analyticsPages[page] && analyticsPages[page].reseedFromURL) {
                cancelOtherPageLoads(page);
                analyticsPages[page].reseedFromURL();
            } else {
                loadPageData(page);
            }
            return;
        }

        // Switch tabs via the same path nav-item clicks use, then load.
        document.querySelectorAll('.nav-item').forEach(function(i) { i.classList.remove('active'); });
        var navItem = document.querySelector('.nav-item[data-page="' + page + '"]');
        if (navItem) navItem.classList.add('active');
        document.querySelectorAll('.page').forEach(function(p) { p.classList.remove('active'); });
        var pageEl = document.getElementById('page-' + page);
        if (pageEl) pageEl.classList.add('active');
        var titleEl = document.getElementById('page-title');
        if (titleEl) titleEl.textContent = navItem ? navItem.textContent.trim() : page;
        if (page !== 'connections') stopConnRefresh();
        if (page !== 'devices') stopPurgePolling();
        // Mirror the popstate handler: for an already-initialized analytics page
        // (alerts/syslog/traps), re-seed its filters from the new URL query so a
        // cross-page deep-link like /admin/alerts?device_id=42 actually applies on
        // a repeat visit (loadPageData's refresh() would reuse stale state).
        if (analyticsPages[page] && analyticsPages[page].reseedFromURL) {
            cancelOtherPageLoads(page);
            analyticsPages[page].reseedFromURL();
        } else {
            loadPageData(page);
        }
    });

    var initialPage = activateTabFromUrl();
    AC.fetchCsrfToken().then(function() { loadPageData(initialPage); });

    // popstate — re-derive page from the URL after browser back/forward.
    // Without this, every sidebar tab click pushed a history entry but
    // the back button only changed the URL bar — the view stayed put
    // because nothing was listening for the transition. Now back/forward
    // re-runs activateTabFromUrl() (which switches the active page +
    // nav-item) and then reseeds analytics pages from URL query string
    // or calls loadPageData for non-analytics pages. Added v0.10.225.
    window.addEventListener('popstate', function() {
        var page = activateTabFromUrl();
        if (page !== 'connections') stopConnRefresh();
        if (page !== 'devices') stopPurgePolling();
        if (analyticsPages[page] && analyticsPages[page].reseedFromURL) {
            cancelOtherPageLoads(page);
            analyticsPages[page].reseedFromURL();
        } else {
            loadPageData(page);
        }
    });

    // Dashboard refresh is owned by FwmonDashboard (admin-dashboard-modules.js),
    // which runs its own visibility-gated 30s poll.
    //
    // There used to be a second 30s timer here calling loadDashboard() ->
    // FwmonDashboard.load() -> fetchData(), phase-offset from the module's own
    // timer — so an open dashboard issued roughly two /dashboard/health requests
    // per 30s instead of one, and this copy also skipped the `!customizing`
    // guard the module's timer applies. Nav-time loading is unaffected: the
    // `case 'dashboard'` branch in loadPageData still calls loadDashboard().
})();
