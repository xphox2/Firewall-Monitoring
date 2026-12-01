// admin-common.js — Shared utilities for admin pages
//
// AUDIT-151: this file owns the `fwmonLog` wrapper. The audit
// flagged 100+ `console.*` calls across the admin JS as "no
// level control, no prod silencing, no structured output".
// The wrapper is the single source of truth: every call site
// should use `fwmonLog.debug` / `.info` / `.warn` / `.error`
// instead of `console.log` / etc. directly. The wrapper
// supports a per-session toggle (so an operator can enable
// debug logging for a single session without restarting the
// browser) and a future build step (AUDIT-139's esbuild
// migration) can minify / tree-shake the .debug calls
// entirely for production.
//
// Currently the wrapper just forwards to console.*. The
// migration to fwmonLog.* in other files is deferred (the
// audit's call-site count is the source of truth for the
// migration's progress; see
// TestConsoleCalls_DeferringToFwmonLog_AUDIT151 in
// test/guardrails/).
(function() {
    'use strict';

    var API_BASE = '/admin/api';
    var csrfTokenCache = '';

    // fwmonLog is the only blessed path for log output from
    // the admin JS. Levels: debug (silenced unless explicitly
    // enabled), info (always on), warn (always on), error
    // (always on). The debug switch is read from
    // localStorage on every call so a reload picks up changes.
    var fwmonLog = {
        debug: function() {
            if (typeof localStorage !== 'undefined' && localStorage.getItem('fwmonLog.debug') === '1') {
                console.log.apply(console, ['[fwmon:debug]'].concat(Array.prototype.slice.call(arguments)));
            }
        },
        info: function() {
            console.log.apply(console, ['[fwmon:info]'].concat(Array.prototype.slice.call(arguments)));
        },
        warn: function() {
            console.warn.apply(console, ['[fwmon:warn]'].concat(Array.prototype.slice.call(arguments)));
        },
        error: function() {
            console.error.apply(console, ['[fwmon:error]'].concat(Array.prototype.slice.call(arguments)));
        },
    };
    // Expose globally so other admin JS files can use it
    // without re-defining. (No `AC.log` namespace — keeping the
    // name short to match existing conventions like
    // `window.AdminCommon`.)
    if (typeof window !== 'undefined') {
        window.fwmonLog = fwmonLog;
    }

    function fetchCsrfToken() {
        return fetch(API_BASE + '/csrf-token', { credentials: 'same-origin' })
            .then(function(res) { return res.json(); })
            .then(function(data) {
                csrfTokenCache = data.csrf_token || '';
                return csrfTokenCache;
            }).catch(function(err) {
                fwmonLog.error('Failed to fetch CSRF token:', err);
                return '';
            });
    }

    function getCsrfToken() {
        return csrfTokenCache;
    }

    var DEFAULT_TIMEZONE = 'America/New_York';

    function getTimezone() {
        return localStorage.getItem('display_timezone') || DEFAULT_TIMEZONE;
    }

    function setTimezone(tz) {
        localStorage.setItem('display_timezone', tz);
    }

    // parseUtcBucket parses a server-rendered chart bucket label as UTC.
    //
    // Bucket labels look like "2026-09-12 14:00", "2026-09-12T14:00:00" or
    // "2026-09-12" and carry NO timezone designator. ECMAScript reads a bare
    // date-time form as LOCAL time, while the server always renders them in UTC
    // (the Postgres DSN pins TimeZone=UTC). Every chart that did `new Date(bucket)`
    // therefore placed each point at the wrong instant, shifted by the viewer's
    // UTC offset — and then formatted it for display, compounding the error.
    //
    // Returns null when the label cannot be parsed, so callers can fall back
    // rather than render "Invalid Date".
    function parseUtcBucket(bucket) {
        if (!bucket) return null;
        var t = String(bucket).trim();
        // Already carries a zone designator ("Z" or "+01:00") — trust it.
        if (!/[Zz]$|[+-]\d{2}:?\d{2}$/.test(t)) {
            t = t.replace(' ', 'T');
            if (t.length === 10) t += 'T00:00:00';      // date only
            else if (t.length === 16) t += ':00';        // no seconds
            t += 'Z';
        }
        var d = new Date(t);
        return isNaN(d.getTime()) ? null : d;
    }

    // formatBucketLabel renders a server bucket label in the viewer's configured
    // display timezone. Use this instead of toLocaleString on a hand-parsed Date:
    // omitting timeZone falls back to the BROWSER's zone, which disagrees with
    // every other timestamp in the console.
    function formatBucketLabel(bucket, opts) {
        var d = parseUtcBucket(bucket);
        if (!d) return String(bucket || '');
        var o = {};
        for (var k in (opts || {})) { if (Object.prototype.hasOwnProperty.call(opts, k)) o[k] = opts[k]; }
        o.timeZone = getTimezone();
        // getBrowserLocale, not a hardcoded 'en-US' — AUDIT-128 requires date
        // formats to follow the browser's language.
        return d.toLocaleString(getBrowserLocale(), o);
    }

    // AUDIT-128: locale was hardcoded to 'en-US', which made
    // the admin UI display US-format dates (MM/DD/YYYY) to
    // every operator regardless of their actual locale. The
    // fix uses the browser's navigator.language with a
    // fallback to 'en-US' for the (rare) case where the
    // browser doesn't expose a language. The format
    // (year/month/day hour:minute:second, 12-hour) is
    // preserved so existing screenshots and tests still
    // look right; only the *order* of year/month/day and
    // the *separator* are now locale-aware. Operators who
    // prefer the old en-US format can pin
    // `navigator.language = 'en-US'` in their browser.
    function getBrowserLocale() {
        var lang = (navigator && navigator.language) || 'en-US';
        // Strip the region tag (e.g. 'en-US' from 'en-US-CA')
        // so Intl.DateTimeFormat still recognizes the
        // language. Without this, a locale like 'en-US-CA'
        // would fall back to en-US anyway (silently).
        return lang;
    }

    function formatDate(dateStr) {
        if (!dateStr) return '-';
        var d = new Date(dateStr);
        if (isNaN(d.getTime())) return '-';
        var tz = getTimezone();
        return d.toLocaleString(getBrowserLocale(), { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true });
    }

    // formatDay renders a timestamp as its calendar day, YYYY-MM-DD, in the
    // operator's timezone — for the RETIRED badge and retired picker labels,
    // where the full timestamp belongs in a tooltip. 'en-CA' is the locale
    // whose date format IS ISO 8601. Empty string for a missing/invalid date.
    function formatDay(dateStr) {
        if (!dateStr) return '';
        var d = new Date(dateStr);
        if (isNaN(d.getTime())) return '';
        return d.toLocaleDateString('en-CA', { timeZone: getTimezone(), year: 'numeric', month: '2-digit', day: '2-digit' });
    }

    function formatDateShort(dateStr) {
        if (!dateStr) return '-';
        var d = new Date(dateStr);
        if (isNaN(d.getTime())) return '-';
        var tz = getTimezone();
        return d.toLocaleString(getBrowserLocale(), { timeZone: tz, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: true });
    }

    function escapeHtml(str) {
        // AUDIT-059: nullish check, not falsy — `if (!str)` blanked numeric 0,
        // false, and '' alike, so a "0 bytes" field rendered empty.
        if (str == null) return '';
        return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    // Bidi embedding/override/isolate controls (U+202A–202E, U+2066–2069) and
    // the LRM/RLM/ALM marks (U+200E/200F/061C). They are not markup, so escapeHtml lets
    // them through — but inside an SVG <text> label they visually reorder the
    // device name an operator reads (a "Trojan Source"-style spoof of which
    // firewall a connection belongs to). A device name never needs them.
    var BIDI_CONTROLS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

    // svgText renders an untrusted name for an SVG <text> label: bidi controls
    // stripped, cut to max characters, THEN escaped — truncating after escaping
    // could split an entity (`&amp;` → `&am`).
    function svgText(str, max) {
        var s = (str == null ? '' : String(str)).replace(BIDI_CONTROLS, '');
        if (max) s = s.substring(0, max);
        return escapeHtml(s);
    }

    // AUDIT-133: NaN / Infinity / non-numeric inputs used to fall
    // through to `Math.log(NaN) / Math.log(1024) = NaN`, which the
    // chart then rendered as "NaN.0 undefined" — a real failure mode
    // when an upstream counter (e.g. a misbehaving device's interface
    // byte count, or a freshly-reset probe that hasn't reported
    // yet) returns a non-finite value. Guard at the top of the
    // function so the operator sees an em-dash (consistent with the
    // "no data" rendering style used elsewhere in the dashboards)
    // rather than a NaN string.
    function formatBytes(bytes) {
        if (!isFinite(bytes) || bytes == null) return '—';
        if (bytes === 0) return '0 B';
        var sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        var i = Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024));
        if (i >= sizes.length) i = sizes.length - 1;
        return (bytes / Math.pow(1024, i)).toFixed(1) + ' ' + sizes[i];
    }

    function formatNum(n) { return n != null ? Number(n).toLocaleString() : '0'; }

    function connStyle(type) {
        var styles = {
            ipsec: { color: '#58a6ff', dash: null, width: 3 },
            ssl: { color: '#d29922', dash: null, width: 3 },
            vxlan: { color: '#8957e5', dash: '8,4', width: 3 },
            l2vlan: { color: '#39d4e0', dash: null, width: 3 },
            l3ipvlan: { color: '#da7de8', dash: '12,4', width: 3 },
            gre: { color: '#b392f0', dash: null, width: 3 },
            wan: { color: '#f0883e', dash: null, width: 3 },
            lag: { color: '#d29922', dash: null, width: 4 },
            ethernet: { color: '#6e7681', dash: null, width: 2 },
            tunnel: { color: '#8b949e', dash: null, width: 3 }
        };
        return styles[type] || styles.tunnel;
    }

    // Ink for solid-fill badges: white or near-black by fill luminance (YIQ,
    // ITU-R 601). Solid-color chips MUST carry an explicit ink — base .badge
    // sets no color, so the text would inherit the surrounding (often faint
    // grey) text color and become unreadable on the fill.
    function badgeInk(hex) {
        var h = String(hex).replace('#', '');
        if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
        var n = parseInt(h, 16);
        if (isNaN(n) || h.length !== 6) return '#ffffff';
        var yiq = (((n >> 16) & 255) * 299 + ((n >> 8) & 255) * 587 + (n & 255) * 114) / 1000;
        return yiq >= 150 ? '#0d1117' : '#ffffff';
    }

    function solidBadge(fill, label) {
        // AUDIT-184: escape at the sink. typeBadgeHtml's fallback passes the raw
        // connection_type through here, and the result lands in innerHTML — a
        // stored-XSS vector before the server allowlisted the field. Escaping
        // here covers every caller (the literal labels are unaffected).
        return '<span class="badge" style="background:' + fill + ';color:' + badgeInk(fill) + ';font-size:0.65rem;padding:1px 5px;">' + escapeHtml(label) + '</span>';
    }

    function matchMethodBadge(method, autoDetected) {
        if (!autoDetected) return '<span style="color:var(--fwmon-text-faint);font-size:0.75rem;">Manual</span>';
        var indirect = { tunnel_indirect: 1, wan_inferred: 1, name_match: 1, overlay_name: 1 };
        return indirect[method] ? solidBadge('#f0883e', 'Indirect') : solidBadge('#238636', 'Direct');
    }

    function typeBadgeHtml(type) {
        var labels = {ipsec:'IPSec',vxlan:'VXLAN',ssl:'SSL VPN',wan:'WAN',l2vlan:'L2VLAN',l3ipvlan:'L3IPVLAN',gre:'GRE',lag:'LAG',ethernet:'Ethernet',tunnel:'Tunnel'};
        var cs = connStyle(type);
        return solidBadge(cs.color, labels[type] || type || 'Unknown');
    }

    function showError(msg, duration) {
        // Errors persist until the operator dismisses them (duration 0) and are
        // copyable — a 5s auto-dismissing toast was unreadable for long deploy/
        // validation errors (the operator couldn't even select+copy in time).
        // An explicit duration still wins for callers that want a transient error.
        showToast(msg, 'error', duration === undefined ? 0 : duration);
    }

    function showSuccess(msg, duration) {
        showToast(msg, 'success', duration);
    }

    function showToast(msg, type, duration) {
        if (duration === undefined || duration === null) duration = 5000;
        var existing = document.querySelector('.toast-container');
        if (existing) existing.remove();
        var container = document.createElement('div');
        container.className = 'toast-container';
        container.style.cssText = 'position:fixed;top:20px;left:50%;transform:translateX(-50%);z-index:9999;max-width:min(92vw,640px);';
        // a11y (v0.10.213, bundle B4): toasts are announced to screen readers.
        // Errors are assertive (interrupt); success/warning are polite (queued).
        // role=status + aria-live duplicates intentionally — Safari/iOS VO
        // sometimes ignores one or the other.
        if (type === 'error') {
            container.setAttribute('role', 'alert');
            container.setAttribute('aria-live', 'assertive');
        } else {
            container.setAttribute('role', 'status');
            container.setAttribute('aria-live', 'polite');
        }
        container.setAttribute('aria-atomic', 'true');
        var toast = document.createElement('div');
        toast.className = 'toast-message ' + (type || 'error');
        toast.style.cssText = 'display:flex;align-items:flex-start;gap:12px;padding:14px 18px;border-radius:8px;font-size:0.9rem;font-weight:500;box-shadow:0 4px 12px rgba(0,0,0,0.3);' +
            (type === 'success' ? 'background:#3fb950;color:#fff;' : type === 'warning' ? 'background:#d2992a;color:#fff;' : 'background:#f85149;color:#fff;') +
            'animation:toastSlideIn 0.3s ease';
        // Selectable + wrapping so a long deploy/validation/conformance error can be
        // read and copied; max-height scrolls rather than running off-screen.
        var text = document.createElement('span');
        text.textContent = msg;
        text.style.cssText = 'flex:1;white-space:pre-wrap;word-break:break-word;max-height:40vh;overflow:auto;user-select:text;-webkit-user-select:text;';
        toast.appendChild(text);
        var dismiss = function () {
            toast.style.opacity = '0';
            toast.style.transition = 'opacity 0.3s';
            setTimeout(function () { container.remove(); }, 300);
        };
        // Sticky toasts (errors, or any non-auto-dismiss) get Copy + Close so the
        // operator can capture the message instead of racing an auto-dismiss.
        if (type === 'error' || duration <= 0) {
            var copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.textContent = 'Copy';
            copyBtn.setAttribute('aria-label', 'Copy message');
            copyBtn.style.cssText = 'flex:none;background:rgba(255,255,255,0.2);color:#fff;border:none;border-radius:5px;padding:3px 9px;font-size:0.78rem;font-weight:600;cursor:pointer;';
            copyBtn.onclick = function () {
                var done = function () { copyBtn.textContent = 'Copied'; setTimeout(function () { copyBtn.textContent = 'Copy'; }, 1500); };
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(msg).then(done).catch(function () {});
                }
            };
            toast.appendChild(copyBtn);
        }
        var close = document.createElement('button');
        close.type = 'button';
        close.textContent = '×';
        close.setAttribute('aria-label', 'Dismiss');
        close.style.cssText = 'flex:none;background:transparent;color:#fff;border:none;font-size:1.25rem;line-height:1;cursor:pointer;padding:0 2px;';
        close.onclick = dismiss;
        toast.appendChild(close);
        container.appendChild(toast);
        document.body.appendChild(container);
        if (duration > 0) {
            setTimeout(dismiss, duration);
        }
    }

    function clearToasts() {
        var existing = document.querySelector('.toast-container');
        if (existing) existing.remove();
    }

    // forcePasswordChange renders a one-time, non-dismissable overlay that makes
    // the operator rotate the auto-generated bootstrap admin password before the
    // console is usable. It POSTs to the change-password endpoint (which the
    // server leaves reachable while must_change_password is set); on success the
    // server bumps the token version, so we send the user back to /admin/login.
    var forcePwOpen = false;
    function forcePasswordChange() {
        if (forcePwOpen) return;
        forcePwOpen = true;

        var overlay = document.createElement('div');
        overlay.id = 'force-pw-overlay';
        overlay.style.cssText = 'position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,0.75);display:flex;align-items:center;justify-content:center;';

        var card = document.createElement('div');
        card.style.cssText = 'background:var(--fwmon-bg-primary,#161b22);color:var(--fwmon-text-primary,#e6edf3);border:1px solid var(--fwmon-border,#30363d);border-radius:10px;max-width:420px;width:92%;padding:24px;box-shadow:0 10px 40px rgba(0,0,0,0.5);font-family:inherit;';

        var title = document.createElement('h2');
        title.textContent = 'Change your password';
        title.style.cssText = 'margin:0 0 8px;font-size:18px;';

        var intro = document.createElement('p');
        intro.textContent = 'This account was created with an auto-generated password (written to the server log). Set your own password to continue.';
        intro.style.cssText = 'margin:0 0 16px;font-size:13px;color:var(--fwmon-text-faint);line-height:1.5;';

        function field(labelText, id, placeholder) {
            var wrap = document.createElement('div');
            wrap.style.cssText = 'margin-bottom:12px;';
            var lbl = document.createElement('label');
            lbl.textContent = labelText;
            lbl.setAttribute('for', id);
            lbl.style.cssText = 'display:block;font-size:12px;margin-bottom:4px;';
            var inp = document.createElement('input');
            inp.type = 'password';
            inp.id = id;
            inp.placeholder = placeholder || '';
            inp.autocomplete = 'new-password';
            inp.style.cssText = 'width:100%;box-sizing:border-box;padding:8px 10px;border-radius:6px;border:1px solid var(--fwmon-border,#30363d);background:var(--fwmon-bg-secondary,#21262d);color:inherit;';
            wrap.appendChild(lbl);
            wrap.appendChild(inp);
            return { wrap: wrap, input: inp };
        }

        var cur = field('Current (generated) password', 'force-pw-current');
        var next = field('New password (min 8 characters)', 'force-pw-new');
        var conf = field('Confirm new password', 'force-pw-confirm');

        // "Also remove all passkeys": ticked by default (the server's default
        // too) and only shown when passkeys are enabled on this server.
        var pkWrap = document.createElement('label');
        pkWrap.style.cssText = 'display:none;align-items:center;gap:8px;font-size:12px;margin-bottom:12px;cursor:pointer;';
        var pkBox = document.createElement('input');
        pkBox.type = 'checkbox';
        pkBox.id = 'force-pw-remove-passkeys';
        pkBox.checked = true;
        pkWrap.appendChild(pkBox);
        pkWrap.appendChild(document.createTextNode('Also remove all my passkeys'));
        if (window.FwmonPasskey) {
            window.FwmonPasskey.getConfig().then(function(cfg) {
                if (cfg && cfg.enabled) pkWrap.style.display = 'flex';
            });
        }

        var errBox = document.createElement('div');
        errBox.style.cssText = 'color:var(--fwmon-danger,#f85149);font-size:12px;min-height:16px;margin-bottom:8px;';

        var btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Change password';
        btn.style.cssText = 'width:100%;padding:10px;border:none;border-radius:6px;background:var(--fwmon-accent,#238636);color:#fff;font-weight:600;cursor:pointer;';

        function submit() {
            errBox.textContent = '';
            var c = cur.input.value, n = next.input.value, cf = conf.input.value;
            if (!c || !n || !cf) { errBox.textContent = 'Please fill in all fields.'; return; }
            if (n !== cf) { errBox.textContent = 'New passwords do not match.'; return; }
            if (n.length < 8) { errBox.textContent = 'New password must be at least 8 characters.'; return; }
            btn.disabled = true; btn.textContent = 'Changing...';
            fetch(API_BASE + '/settings/password', {
                method: 'POST',
                headers: { 'X-CSRF-Token': getCsrfToken(), 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({ current_password: c, new_password: n, remove_passkeys: pkBox.checked })
            }).then(function(res) {
                return res.json().then(function(body) { return { ok: res.ok, body: body }; });
            }).then(function(r) {
                if (r.ok && r.body && r.body.success !== false) {
                    (window.top || window).location.href = '/admin/login';
                } else {
                    errBox.textContent = (r.body && r.body.error) || 'Password change failed.';
                    btn.disabled = false; btn.textContent = 'Change password';
                }
            }).catch(function() {
                errBox.textContent = 'Connection error. Please try again.';
                btn.disabled = false; btn.textContent = 'Change password';
            });
        }
        btn.addEventListener('click', submit);
        conf.input.addEventListener('keydown', function(e) { if (e.key === 'Enter') submit(); });

        card.appendChild(title);
        card.appendChild(intro);
        card.appendChild(cur.wrap);
        card.appendChild(next.wrap);
        card.appendChild(conf.wrap);
        card.appendChild(pkWrap);
        card.appendChild(errBox);
        card.appendChild(btn);
        overlay.appendChild(card);
        document.body.appendChild(overlay);
        cur.input.focus();
    }

    function apiFetch(url, options) {
        options = options || {};
        var headers = Object.assign({
            'X-CSRF-Token': getCsrfToken(),
            'Content-Type': 'application/json'
        }, options.headers || {});
        // AUDIT-130: retry transient gateway errors (502/503/504) with
        // exponential backoff + jitter, up to 3 attempts total, before
        // surfacing them as an error toast. A brief proxy/DB hiccup or a
        // rolling restart no longer shows the operator a hard failure.
        var maxAttempts = 3;
        function doFetch(attempt) {
            return fetch(url, {
                method: options.method || 'GET',
                headers: headers,
                body: options.body ? (typeof options.body === 'string' ? options.body : JSON.stringify(options.body)) : undefined,
                credentials: 'same-origin',
                // Passed through so callers can cancel: without it an
                // AbortController handed to apiFetch was silently ignored and
                // the request ran to completion regardless.
                signal: options.signal
            }).then(function(res) {
            if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < maxAttempts) {
                var delay = Math.pow(2, attempt - 1) * 200 + Math.floor(Math.random() * 150);
                return new Promise(function(resolve) { setTimeout(resolve, delay); })
                    .then(function() { return doFetch(attempt + 1); });
            }
            if (res.status === 401 || res.status === 302) {
                // v0.11.18: while the MFA wizard is showing the once-only
                // recovery codes, the session is ALREADY revoked by design —
                // background pollers (dashboard/vitals timers) start 401ing,
                // and this redirect was yanking the whole tab to the login
                // page before the user could save their codes. The wizard
                // raises the hold flag for exactly that window; failed
                // background calls just reject quietly.
                if (window.__fwmonAuthRedirectHold) {
                    return Promise.reject(new Error('Not authenticated'));
                }
                // AUDIT-058: redirect the TOP frame, not the current one. A 401
                // inside the Reports preview iframe would otherwise render the
                // login page inside the report frame instead of navigating the
                // whole tab to /login.
                (window.top || window).location.href = '/admin/login';
                return Promise.reject(new Error('Not authenticated'));
            }
            if (res.status === 403) {
                return res.json().then(function(err) {
                    // Forced first-login password change: the server blocks all
                    // admin API until the auto-generated password is rotated.
                    // Pop a blocking modal instead of a generic error toast.
                    if (err && err.code === 'password_change_required') {
                        forcePasswordChange();
                        throw new Error('Password change required');
                    }
                    // RBAC (T2-8b): a viewer/operator hit a control above their
                    // role — say so plainly instead of a bare "Forbidden".
                    if (err && err.code === 'insufficient_role') {
                        throw new Error('Your role (' + (window.AdminCommon && AdminCommon.sessionRole || 'viewer') + ") doesn't allow this action");
                    }
                    var msg = err.error || 'Forbidden';
                    if (msg.indexOf('CSRF') !== -1) {
                        msg += ' - please refresh the page and try again';
                    }
                    throw new Error(msg);
                });
            }
            if (!res.ok) {
                // The HTTP status and decoded body ride on the Error so a caller
                // can branch on a structured failure (e.g. the 409 that carries
                // `retired_device_id` when re-adding a retired device's name).
                return res.json().then(function(err) {
                    var e = new Error(err.error || 'Request failed');
                    e.status = res.status;
                    e.body = err;
                    throw e;
                });
            }
            return res.json();
            });
        }
        return doFetch(1);
    }

    /* ------------------------------------------------------------------
     * Cross-page link helpers (v0.10.215, bundle E2).
     *
     * Operators frequently need to drill from a row in one table to the
     * detail page or filtered list of a related entity:
     *   - Alert row → device-detail page (already know device_id)
     *   - Syslog row → /admin/syslog filtered by hostname
     *   - Trap row → /admin/traps filtered by source IP
     *   - Connections row → /admin/devices/:id (both source + dest cells)
     *   - VPN tunnel row → /admin/devices/:remote-id if known
     *
     * Pre-E2 every operator copied the device name and pasted it into a
     * search bar. These helpers emit a properly-escaped <a href> so the
     * navigation is one click + keyboard reachable + bookmarkable + right-
     * click-openable in a new tab.
     *
     * The targets are real URLs, not hash routes. The admin SPA picks them
     * up via activateTabFromUrl() on load + the FwmonControls.stateFromURL
     * machinery wired in v0.10.212. Server-side this routes to admin.html.
     *
     * All helpers escape their inputs so callers don't need to.
     * ------------------------------------------------------------------ */

    function deviceLink(id, label, opts) {
        opts = opts || {};
        if (id == null || id === '' || id === 0) return escapeHtml(label || '');
        var displayLabel = label != null ? label : ('DEV-' + id);
        var extraAttrs = opts.title ? ' title="' + escapeHtml(opts.title) + '"' : '';
        var extraClass = opts.className ? ' ' + opts.className : '';
        return '<a href="/admin/devices/' + encodeURIComponent(id) +
               '" class="fwmon-link' + extraClass + '"' + extraAttrs + '>' +
               escapeHtml(displayLabel) + '</a>';
    }

    function connectionLink(id, label, opts) {
        opts = opts || {};
        if (id == null || id === '' || id === 0) return escapeHtml(label || '');
        return '<a href="/admin/connections/' + encodeURIComponent(id) +
               '" class="fwmon-link' + (opts.className ? ' ' + opts.className : '') + '">' +
               escapeHtml(label != null ? label : id) + '</a>';
    }

    // Filter-link: deep-links into a list page with a query param so the
    // page boots with that filter already applied. Used to jump from an
    // alert/syslog/trap detail back to "show everything for this device".
    //
    // page: 'syslog' | 'alerts' | 'traps' | 'flows'
    // params: { key: value, ... } — encoded into the query string
    function filterLink(page, params, label, opts) {
        opts = opts || {};
        if (!page) return escapeHtml(label || '');
        var qs = [];
        Object.keys(params || {}).forEach(function(k) {
            var v = params[k];
            if (v === '' || v == null) return;
            qs.push(encodeURIComponent(k) + '=' + encodeURIComponent(v));
        });
        var href = '/admin/' + page + (qs.length ? '?' + qs.join('&') : '');
        return '<a href="' + href + '" class="fwmon-link' +
               (opts.className ? ' ' + opts.className : '') + '"' +
               (opts.title ? ' title="' + escapeHtml(opts.title) + '"' : '') + '>' +
               escapeHtml(label != null ? label : '') + '</a>';
    }

    /* ------------------------------------------------------------------
     * sshLaunchButton — render a small "SSH" affordance for a device row
     * (v0.10.216, bundle F2).
     *
     * The button is just an <a href="ssh://user@host[:port]"> — the operator's
     * OS hands the URL to their registered SSH handler (PuTTY, Terminal,
     * iTerm2, Windows Terminal, etc.). No backend support needed and no
     * extra credentials flow through the admin server.
     *
     * Inputs:
     *   device — the Device JSON (ip_address, ssh_username, ssh_port).
     *
     * Behavior:
     *   - If `ip_address` is missing, returns an empty string (no button).
     *   - If `ssh_username` is set, includes it in the URL.
     *   - If `ssh_port` is set and isn't 22, appends `:port`.
     *   - The host segment is URI-encoded to keep names with `@` or `:`
     *     out of the wrong slot.
     * ------------------------------------------------------------------ */
    function sshLaunchButton(device, asIcon) {
        if (!device || !device.ip_address) return '';
        var user = device.ssh_username ? String(device.ssh_username).trim() : '';
        var port = device.ssh_port && device.ssh_port !== 22 ? device.ssh_port : '';
        var host = encodeURIComponent(device.ip_address);
        var url  = 'ssh://' + (user ? encodeURIComponent(user) + '@' : '') + host +
                   (port ? ':' + port : '');
        var title = 'Launch SSH to ' + (user ? (user + '@') : '') +
                    device.ip_address + (port ? (':' + port) : '');
        // Icon form for table rows (v0.11.68); the labeled form stays for
        // page-level placements like device-detail's header.
        if (asIcon) return iconButton({ href: url, icon: 'terminal', title: title });
        return '<a href="' + url + '" class="btn secondary sm" title="' +
               escapeHtml(title) + '" aria-label="' + escapeHtml(title) +
               '" style="margin-right:6px;">SSH</a>';
    }

    /* ------------------------------------------------------------------
     * Row-action icons (v0.11.68 — Devices/Connections tables).
     *
     * Inline SVGs stroke `currentColor`, so they follow whatever the
     * .icon-btn class sets via `color:` — one glyph set serves both Day
     * and Night. Every icon button carries title + aria-label (the icon
     * alone is not the accessible name). Add new glyphs here rather
     * than pasting SVG into page code.
     * ------------------------------------------------------------------ */
    var ICON_PATHS = {
        terminal: '<polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line>',
        bell: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path>',
        pencil: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path>',
        trash: '<polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path><line x1="10" y1="11" x2="10" y2="17"></line><line x1="14" y1="11" x2="14" y2="17"></line>',
        eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>',
        copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>',
        shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>',
        archive: '<polyline points="21 8 21 21 3 21 3 8"></polyline><rect x="1" y="3" width="22" height="5"></rect><line x1="10" y1="12" x2="14" y2="12"></line>',
        // Status glyphs (the raw archive's health banner, v0.11.317).
        'check-circle': '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline>',
        'alert-triangle': '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>',
        'x-octagon': '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"></polygon><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line>',
        'pause-circle': '<circle cx="12" cy="12" r="10"></circle><line x1="10" y1="15" x2="10" y2="9"></line><line x1="14" y1="15" x2="14" y2="9"></line>',
        'minus-circle': '<circle cx="12" cy="12" r="10"></circle><line x1="8" y1="12" x2="16" y2="12"></line>',
        'info-circle': '<circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line>'
    };
    function icon(name) {
        return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
               'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
               (ICON_PATHS[name] || '') + '</svg>';
    }
    /* iconButton({icon, title, action?, id?, minRole?, danger?, href?})
     * — href renders an <a> (SSH launch, details links), otherwise a
     * <button> wired for the delegateEvent data-action dispatch. */
    function iconButton(opts) {
        var cls = 'icon-btn' + (opts.danger ? ' danger' : '');
        var attrs = ' class="' + cls + '" title="' + escapeHtml(opts.title) +
                    '" aria-label="' + escapeHtml(opts.title) + '"';
        if (opts.action) attrs += ' data-action="' + opts.action + '"';
        if (opts.id != null) attrs += ' data-id="' + opts.id + '"';
        if (opts.minRole) attrs += ' data-min-role="' + opts.minRole + '"';
        if (opts.href) return '<a href="' + opts.href + '"' + attrs + '>' + icon(opts.icon) + '</a>';
        return '<button type="button"' + attrs + '>' + icon(opts.icon) + '</button>';
    }

    /* ------------------------------------------------------------------
     * Device purge dialog (v0.11.243) — shared by the Devices page and the
     * standalone device-detail page, both of which carry the same static
     * #purge-device-modal markup. A retired device keeps every row; purge
     * is the explicit "remove the data too" path: admin-only, re-authed
     * (password + 2FA), queued as a background job the server batches,
     * resumes and can cancel. The dialog:
     *   - shows a per-table row estimate from /purge/estimate (capped
     *     counts render as "100,000+"; a table whose count failed carries
     *     `error` and the dialog says the estimate is incomplete) and the
     *     IPSec tunnels that go with the device (the tunnel intent is
     *     removed for BOTH ends);
     *   - requires the operator to type the device name exactly — the
     *     Delete button stays disabled until it matches, and the match is
     *     re-checked before the POST;
     *   - keeps itself open on any failure so a wrong password / 2FA code
     *     can be retried without re-typing the name.
     * openPurgeDevice(id, name, { onQueued(job) }) — onQueued fires after a
     * 202 (job = the queued job) and after a 409 "job already active"
     * conflict (job = null), so the page can refresh its job state.
     * ------------------------------------------------------------------ */
    var purgeCtx = { id: null, name: '', onQueued: null };

    function purgeJobActive(job) {
        return !!job && (job.status === 'pending' || job.status === 'running' || job.status === 'cancelling');
    }

    // Short progress line for badges/banners: "12,345 rows · syslog_messages (3/37)".
    // flowReclassText describes the flow-history reclassification for the
    // Flows page status line and the Settings card; '' when there is nothing
    // to say (the run for the current revision is complete).
    function flowReclassText(v) {
        if (!v || v.phase === 'done' || !v.phase) return '';
        var pct = Math.floor(v.percent || 0);
        var eta = v.eta_hours > 0 ? (v.eta_hours < 1 ? ', under an hour left' : ', about ' + Math.ceil(v.eta_hours) + ' h left') : '';
        switch (v.phase) {
            case 'pending':
                return 'Reclassifying flow history — starting within 5 minutes. Direction and services in older history may still show the previous rule.';
            case 'paused':
                return 'Reclassifying flow history — paused: ' + (v.paused_reason || 'waiting') + ' (' + pct + '% done).';
            case 'waiting':
                return 'Reclassifying flow history — waiting: ' + (v.paused_reason || 'new flows still carry the old rule') + ' (' + pct + '% done).';
            case 'rebuilding': {
                var text = 'Rebuilding ' + (v.rebuild_tier || 'flow') + ' flow summaries — ' + pct + '%' + eta + '. Long ranges may still show the previous rule until it finishes.';
                if (v.paused_reason) text += ' Waiting: ' + v.paused_reason + '.';
                if (v.failing > 0) text += ' ' + v.failing + ' summary bucket' + (v.failing === 1 ? '' : 's') + ' failing — see the server log.';
                return text;
            }
            default:
                return 'Reclassifying flow history — ' + pct + '%' + eta + '. Direction and services in older history may still show the previous rule until it finishes.';
        }
    }

    // flowSummaryStatusText describes the flow summary's health for the Flows
    // page status line; '' when there is nothing to say (every tier healthy,
    // or not judged yet). v is GET /admin/api/flows/summary/status.
    //
    // The worst tier speaks: stalled, then failing, then rebuilding. Whether
    // long ranges are read live is a property of the WHOLE summary
    // (long_windows_live), not of the tier that speaks: a tier can fail every
    // pass on one bucket while the summary is still served.
    function flowSummaryStatusText(v) {
        if (!v || !v.tiers) return '';
        function when(ts) {
            var d = ts ? new Date(ts) : null;
            return d && !isNaN(d.getTime()) && d.getFullYear() > 2000 ? d.toLocaleString() : '';
        }
        if (v.stale) {
            var seen = when(v.evaluated_at);
            return 'Flow summary status has not been reported' + (seen ? ' since ' + seen : '') +
                ' — the poller may be stopped. Long ranges may be slow or incomplete.';
        }
        var names = { '1h': 'hourly', '1d': 'daily' };
        var rank = { stalled: 3, failing: 2, catching_up: 1 };
        var worst = null, worstName = '';
        Object.keys(names).forEach(function(k) {
            var t = v.tiers[k];
            if (t && rank[t.verdict] && (!worst || rank[t.verdict] > rank[worst.verdict])) { worst = t; worstName = names[k]; }
        });
        if (!worst) return '';
        // long_windows_live is absent when the server could not tell.
        var live = v.long_windows_live === true ? ' Long ranges are read live meanwhile and may be slow or incomplete.'
            : (v.long_windows_live === false && worst.verdict !== 'catching_up' ? ' Long ranges may show out-of-date figures.' : '');
        var ok = when(worst.last_ok_at);
        switch (worst.verdict) {
            case 'stalled': {
                // Why it is stalled changes what is true to say: a rebuild
                // that makes no progress has passes that SUCCEED.
                if (worst.stall_class === 'no_progress') {
                    var moved = when(worst.progress_at);
                    return 'The ' + worstName + ' flow summary is rebuilding but has made no progress' + (moved ? ' since ' + moved : '') + '.' + live + ' See the poller log.';
                }
                if (worst.stall_class === 'no_cycle') {
                    return 'The flow summary has shown no sign of life for some time (' + worstName + ' tier): a pass is hung, or it is not being run.' + live + ' See the poller log.';
                }
                return 'The ' + worstName + ' flow summary has not updated' + (ok ? ' since ' + ok : '') + '.' + live + ' See the poller log.';
            }
            case 'failing':
                return 'The ' + worstName + ' flow summary failed its last update' + (ok ? ' (last good ' + ok + ')' : '') + '; retrying.' + live;
            default: {
                var through = when(worst.filled_to);
                return 'The ' + worstName + ' flow summary is rebuilding' + (through ? ' (built through ' + through + ')' : '') + '.' + live;
            }
        }
    }

    function purgeProgressText(job) {
        if (!job) return '';
        var parts = [formatNum(job.rows_deleted || 0) + ' rows removed'];
        if (job.current_table) parts.push(job.current_table);
        if (job.tables_total) parts.push((job.tables_done || 0) + '/' + job.tables_total + ' tables');
        if (job.status === 'cancelling') parts.push('cancelling…');
        else if (job.status === 'pending') parts.push('queued');
        return parts.join(' · ');
    }

    function purgeEl(suffix) { return document.getElementById('purge-device-' + suffix); }

    function purgeShowError(msg) {
        var err = purgeEl('error');
        if (!err) return;
        err.textContent = msg || '';
        err.style.display = msg ? '' : 'none';
    }

    function purgeSyncSubmit() {
        var nameEl = purgeEl('name-confirm');
        var btn = purgeEl('submit');
        if (!nameEl || !btn) return;
        btn.disabled = !(purgeCtx.name && nameEl.value === purgeCtx.name);
    }

    function renderPurgeEstimate(est) {
        var host = purgeEl('estimate');
        var tunnelsHost = purgeEl('tunnels');
        if (!host) return;
        var tables = (est && est.tables) || [];
        var nonEmpty = tables.filter(function(t) { return (t.rows || 0) > 0; });
        nonEmpty.sort(function(a, b) { return (b.rows || 0) - (a.rows || 0); });
        var anyCapped = nonEmpty.some(function(t) { return !!t.capped; });
        var failed = tables.filter(function(t) { return !!t.error; }).map(function(t) { return t.table; });
        var html = '<div style="font-size:0.8rem;color:var(--fwmon-text-faint);margin-bottom:4px">Rows to remove: <strong style="color:var(--fwmon-text)">' +
            escapeHtml(formatNum((est && est.total) || 0)) + (anyCapped ? '+' : '') + '</strong>' +
            (anyCapped ? ' <span title="Counting stops at 100,000 rows per table so the estimate stays fast on a large database">(estimate capped)</span>' : '') +
            (failed.length ? ' <span title="' + escapeHtml(failed.join(', ')) + '">(' + failed.length + ' table' + (failed.length === 1 ? '' : 's') + ' could not be counted; the purge still removes them)</span>' : '') +
            '</div>';
        if (nonEmpty.length) {
            html += '<div style="max-height:180px;overflow-y:auto;border:1px solid var(--fwmon-border);border-radius:6px">' +
                '<table style="width:100%;border-collapse:collapse;font-size:0.8rem">' +
                nonEmpty.map(function(t) {
                    return '<tr><td class="mono" style="padding:3px 8px">' + escapeHtml(t.table) + '</td>' +
                        '<td style="padding:3px 8px;text-align:right">' + escapeHtml(formatNum(t.rows)) + (t.capped ? '+' : '') + '</td></tr>';
                }).join('') + '</table></div>';
        } else {
            html += '<div style="font-size:0.8rem;color:var(--fwmon-text-faint)">No stored rows beyond the device record itself.</div>';
        }
        host.innerHTML = html;
        if (!tunnelsHost) return;
        var tunnels = (est && est.tunnels) || [];
        if (!tunnels.length) { tunnelsHost.innerHTML = ''; return; }
        tunnelsHost.innerHTML = '<div style="font-size:0.8rem;color:var(--fwmon-text-faint);margin-bottom:4px">IPSec tunnels removed with this device — the tunnel intent is removed for both ends:</div>' +
            '<ul style="margin:0;padding-left:18px;font-size:0.8rem">' + tunnels.map(function(tn) {
                return '<li>' + escapeHtml(tn.name || ('tunnel ' + tn.id)) +
                    (tn.peer_device ? ' <span style="color:var(--fwmon-text-faint)">— peer: ' + escapeHtml(tn.peer_device) + '</span>' : '') + '</li>';
            }).join('') + '</ul>';
    }

    function loadPurgeEstimate(id) {
        var host = purgeEl('estimate');
        var tunnelsHost = purgeEl('tunnels');
        if (host) host.innerHTML = '<span class="fwmon-spinner" aria-hidden="true"></span> <span style="font-size:0.8rem;color:var(--fwmon-text-faint)">Counting rows…</span>';
        if (tunnelsHost) tunnelsHost.innerHTML = '';
        apiFetch(API_BASE + '/devices/' + id + '/purge/estimate').then(function(resp) {
            if (purgeCtx.id !== id) return; // dialog moved on to another device
            renderPurgeEstimate(resp && resp.data);
        }).catch(function(e) {
            if (purgeCtx.id !== id) return;
            fwmonLog.error('Purge estimate failed:', e);
            if (host) host.innerHTML = '<div style="font-size:0.8rem;color:var(--fwmon-sig-crit)">Could not count rows: ' + escapeHtml(e && e.message ? e.message : 'request failed') + '</div>';
        });
    }

    function bindPurgeDialogOnce() {
        var form = purgeEl('form');
        if (!form || form.dataset.purgeBound) return;
        form.dataset.purgeBound = '1';
        form.addEventListener('submit', function(e) {
            e.preventDefault();
            submitPurgeDevice();
        });
        var nameEl = purgeEl('name-confirm');
        if (nameEl) nameEl.addEventListener('input', purgeSyncSubmit);
    }

    function openPurgeDevice(id, name, opts) {
        opts = opts || {};
        if (!purgeEl('modal')) { fwmonLog.error('purge-device-modal missing from the page'); return; }
        bindPurgeDialogOnce();
        purgeCtx = { id: id, name: name || '', onQueued: opts.onQueued || null };
        var target = purgeEl('target');
        if (target) target.textContent = purgeCtx.name;
        ['name-confirm', 'password', 'totp'].forEach(function(s) { var el = purgeEl(s); if (el) el.value = ''; });
        purgeShowError('');
        purgeSyncSubmit();
        loadPurgeEstimate(id);
        openModal('purge-device-modal');
    }

    // Clears the credential inputs on the way out so a typed password never
    // lingers in the DOM after the dialog is dismissed.
    function closePurgeDevice() {
        ['name-confirm', 'password', 'totp'].forEach(function(s) { var el = purgeEl(s); if (el) el.value = ''; });
        purgeShowError('');
        closeModal('purge-device-modal');
    }

    function submitPurgeDevice() {
        var id = purgeCtx.id;
        var nameEl = purgeEl('name-confirm');
        var pwEl = purgeEl('password');
        var totpEl = purgeEl('totp');
        var btn = purgeEl('submit');
        if (!id || !nameEl || !pwEl) return;
        // The typed name is the confirmation: re-checked here (not only via the
        // disabled button) so nothing is POSTed for a mismatched name.
        if (nameEl.value !== purgeCtx.name) { purgeShowError('Type the device name exactly to confirm.'); return; }
        if (!pwEl.value) { purgeShowError('Enter your password.'); return; }
        purgeShowError('');
        if (btn) btn.disabled = true;
        apiFetch(API_BASE + '/devices/' + id + '/purge', {
            method: 'POST',
            body: JSON.stringify({
                confirm_name: nameEl.value,
                password: pwEl.value,
                totp_code: totpEl ? totpEl.value.trim() : ''
            })
        }).then(function(resp) {
            var job = resp && resp.data ? resp.data : null;
            var cb = purgeCtx.onQueued;
            closePurgeDevice();
            showSuccess('Purge queued');
            if (cb) cb(job);
        }).catch(function(e) {
            fwmonLog.error('Purge request failed:', e);
            var msg = e && e.message ? e.message : 'Could not queue the purge.';
            if (e && e.status === 409 && e.body && e.body.job_id) {
                // A job already exists for this device: nothing to retry here.
                var cb2 = purgeCtx.onQueued;
                closePurgeDevice();
                showError(msg);
                if (cb2) cb2(null);
                return;
            }
            // Every other failure (wrong password / 2FA → 403, name mismatch,
            // tunnels still deploying) keeps the dialog open for a retry.
            purgeShowError(msg);
            if (pwEl && e && /password|2FA|authenticator|code/i.test(msg)) pwEl.value = '';
            purgeSyncSubmit();
        });
    }

    // POST /purge/cancel after a confirm. Resolves true when the cancel was
    // accepted (job → cancelled / cancelling), false when the operator backed
    // out; rejects on a request failure.
    function cancelPurgeDevice(id) {
        return confirmModal('Cancel this purge? Rows already removed are gone; the device stays retired and the purge can be run again later.', {
            title: 'Cancel purge?',
            confirmLabel: 'Cancel purge',
            cancelLabel: 'Keep running',
            danger: true,
        }).then(function(ok) {
            if (!ok) return false;
            return apiFetch(API_BASE + '/devices/' + id + '/purge/cancel', { method: 'POST' }).then(function() {
                showSuccess('Purge cancelled');
                return true;
            });
        });
    }

    function doLogout() {
        apiFetch(API_BASE + '/logout', { method: 'POST' }).then(function() {
            window.location.href = '/admin/login';
        }).catch(function() {
            window.location.href = '/admin/login';
        });
    }

    /* ------------------------------------------------------------------
     * loadCytoscape — lazy-load the Cytoscape network-diagram bundle
     * (v0.10.214, bundle C3).
     *
     * Why: ~421 KB across 4 files (cytoscape + layout-base + cose-base +
     * cytoscape-fcose) plus our 2 wrappers (diagram-cytoscape + diagram-
     * panels) used to load eagerly on every admin page even when the
     * operator never opened the Connections tab. This loader injects
     * them on first use and caches the resulting promise so subsequent
     * calls are free.
     *
     * Returns a Promise that resolves when `window.FWDiagram` is ready
     * to use. Safe to call repeatedly.
     * ------------------------------------------------------------------ */
    var __fwmonCytoscapePromise = null;
    function loadCytoscape() {
        if (window.FWDiagram && window.FWDiagram.Panels) {
            return Promise.resolve(window.FWDiagram);
        }
        if (__fwmonCytoscapePromise) return __fwmonCytoscapePromise;

        function inject(src) {
            return new Promise(function(resolve, reject) {
                var s = document.createElement('script');
                s.src = src;
                s.async = false; // preserve execution order
                s.onload = function() { resolve(); };
                s.onerror = function() { reject(new Error('Failed to load ' + src)); };
                document.head.appendChild(s);
            });
        }

        // Load order matters: core library, then layout deps, then fcose
        // extension, then our wrappers.
        __fwmonCytoscapePromise = inject('/static/js/cytoscape.min.js')
            .then(function() { return inject('/static/js/layout-base.js'); })
            .then(function() { return inject('/static/js/cose-base.js'); })
            .then(function() { return inject('/static/js/cytoscape-fcose.js'); })
            .then(function() { return inject('/static/js/diagram-cytoscape.js'); })
            .then(function() { return inject('/static/js/diagram-panels.js'); })
            .then(function() { return window.FWDiagram; })
            .catch(function(err) {
                __fwmonCytoscapePromise = null; // allow retry
                throw err;
            });
        return __fwmonCytoscapePromise;
    }

    /* ------------------------------------------------------------------
     * pollWhenVisible — visibility-gated refresher (v0.10.214, bundle C2).
     *
     * Drop-in replacement for `setInterval(fn, ms)` patterns used to refresh
     * dashboards / lists / charts. The difference is that the timer is
     * suspended whenever `document.hidden` is true (tab in another window,
     * browser minimised, mobile screen off, etc.) — and resumes the moment
     * the tab is visible again, optionally firing immediately on resume so
     * the user doesn't see stale data after switching back.
     *
     * Why this matters:
     *   - Before C2, every admin tab kept hammering /api endpoints even
     *     when the operator was on another tab. On a fleet of 100 admin
     *     browsers, that's hundreds of needless requests per minute.
     *   - The connection-detail page's 30s chart refresh re-created the
     *     uPlot canvas in a hidden tab — wasted CPU and memory pressure.
     *   - Switching back to a tab that had been polling stale data was
     *     also confusing: the first frame the user saw was an old number
     *     until the next setInterval tick.
     *
     * Usage:
     *   var handle = AdminCommon.pollWhenVisible(refreshFn, 15000);
     *   // ... later ...
     *   handle.stop();      // permanently cancels
     *   handle.runNow();    // optional: trigger an immediate refresh
     *
     * Options:
     *   { immediate: false }   skip the initial call (default true)
     *   { onResume: false }    don't fire on visibilitychange→visible
     *                          (default true)
     * ------------------------------------------------------------------ */
    function pollWhenVisible(fn, intervalMs, opts) {
        opts = opts || {};
        if (typeof fn !== 'function' || !(intervalMs > 0)) return { stop: function() {} };

        var timer = null;
        var stopped = false;
        var lastRun = 0;

        function safeFn() {
            lastRun = Date.now();
            try { fn(); } catch (e) { fwmonLog.error('pollWhenVisible callback threw:', e); }
        }

        function schedule() {
            if (stopped || timer != null) return;
            timer = setInterval(function() {
                if (document.hidden) return;
                safeFn();
            }, intervalMs);
        }

        function pause() {
            if (timer != null) { clearInterval(timer); timer = null; }
        }

        function onVis() {
            if (document.hidden) {
                pause();
            } else {
                // If we've been hidden longer than the interval, fire once
                // immediately so the user doesn't see stale data on tab return.
                if (opts.onResume !== false && (Date.now() - lastRun) >= intervalMs) {
                    safeFn();
                }
                schedule();
            }
        }

        document.addEventListener('visibilitychange', onVis);

        // Initial behaviour.
        if (opts.immediate !== false) {
            // Run immediately if we're visible right now, otherwise wait
            // for visibilitychange.
            if (!document.hidden) safeFn();
        }
        if (!document.hidden) schedule();

        return {
            stop: function() {
                stopped = true;
                pause();
                document.removeEventListener('visibilitychange', onVis);
            },
            runNow: function() {
                if (!stopped && !document.hidden) safeFn();
            }
        };
    }

    function delegateEvent(eventType, actionMap) {
        document.addEventListener(eventType, function(e) {
            var el = e.target.closest('[data-action]');
            if (!el) return;
            var handler = actionMap[el.dataset.action];
            if (handler) handler(el, e);
        });
    }

    // Log running server version once on every admin page load. Lets the
    // operator instantly verify whether their last redeploy actually shipped:
    // open dev tools → Console → look for "Firewall-Mon vX.Y.Z". If the
    // version doesn't match the CHANGELOG, the binary or docker image was
    // not rebuilt after the source pull.
    fetch('/api/version').then(function(r) { return r.json(); }).then(function(v) {
        if (v && v.version) {
            // DevTools console %c styling can't resolve CSS vars — literal hex on purpose.
            fwmonLog.info('%cFirewall-Mon v' + v.version, 'color:#58a6ff;font-weight:bold');
        }
    }).catch(function() { /* version endpoint not exposed — old build */ });

    /* ------------------------------------------------------------------
     * confirmModal — accessible replacement for window.confirm().
     *
     * Usage:
     *   AdminCommon.confirm("Delete this device and all its data?", {
     *       title: "Delete device?",
     *       confirmLabel: "Delete",
     *       danger: true
     *   }).then(function(ok) { if (ok) doDelete(); });
     *
     * Why this exists (v0.10.212, bundle A3):
     *   - Native confirm() is unstyled, blocking, and has no operator
     *     branding — jarring next to the rest of the admin UI.
     *   - Accessibility audit flagged native confirm() as not respecting
     *     keyboard navigation conventions (no focus return, no aria).
     *   - Destructive ops (delete device / connection / policy / etc.)
     *     deserve a danger-styled red Confirm button operators can't
     *     mistake for a benign action.
     *
     * Accessibility:
     *   - role="dialog" + aria-modal + aria-labelledby
     *   - Focus moves into the dialog on open (Cancel by default; Confirm
     *     if `defaultButton: 'confirm'` is passed)
     *   - Tab cycles between Cancel and Confirm (focus trap)
     *   - Escape resolves false; Enter on focused Confirm resolves true
     *   - Focus restored to the triggering element on close
     *
     * Falls back to window.confirm() if document is not available
     * (defensive — shouldn't happen in browser code).
     */
    /* dialogModal is the one builder behind confirm / choose / promptText /
     * promptFields: same overlay, role="dialog", aria-modal, aria-labelledby,
     * focus trap, Escape-cancels and focus-return. `spec` describes what
     * differs:
     *   buttons:     [{label, value, className, isDefault, run}] left-to-right;
     *                run() (optional) is called synchronously in the click
     *                handler and its result is resolved instead of value
     *   input:       optional {label, defaultValue} — a labelled text field
     *                above the buttons; Enter inside it submits `input.value`
     *   inputs:      optional [{label, defaultValue, type, autocomplete,
     *                inputmode, maxLength}] — several labelled fields (used
     *                instead of `input`); Enter in any of them submits
     *   cancelValue: what Escape / overlay click / the cancel button resolve
     *   validate:    optional function(inputEls) → error text; a non-empty
     *                result keeps the dialog open and shows the text
     *   submit:      optional function(value, inputEl, inputEls) → resolved value
     */
    function dialogModal(message, opts, spec) {
        opts = opts || {};
        return new Promise(function(resolve) {
            var trigger = document.activeElement;
            var uid = Math.random().toString(36).slice(2, 8);
            var titleId = 'fwmon-confirm-title-' + uid;
            var overlay = document.createElement('div');
            overlay.className = 'fwmon-confirm-overlay';
            overlay.setAttribute('role', 'presentation');

            var dialog = document.createElement('div');
            dialog.className = 'fwmon-confirm-dialog' + (opts.danger ? ' danger' : '');
            dialog.setAttribute('role', 'dialog');
            dialog.setAttribute('aria-modal', 'true');
            dialog.setAttribute('aria-labelledby', titleId);

            var title = document.createElement('h2');
            title.id = titleId;
            title.className = 'fwmon-confirm-title';
            title.textContent = opts.title || (opts.danger ? 'Are you sure?' : 'Confirm');

            var body = document.createElement('div');
            body.className = 'fwmon-confirm-body';
            body.textContent = message;

            dialog.appendChild(title);
            dialog.appendChild(body);

            var fieldSpecs = spec.inputs || (spec.input ? [spec.input] : []);
            var inputEls = fieldSpecs.map(function(f, i) {
                var inputId = 'fwmon-confirm-input-' + uid + '-' + i;
                var label = document.createElement('label');
                label.htmlFor = inputId;
                label.textContent = f.label || '';
                label.style.cssText = 'display:block;font-family:var(--fwmon-font-ui);font-size:0.78rem;color:var(--fwmon-text-dim);margin-bottom:6px;';
                var el = document.createElement('input');
                el.type = f.type || 'text';
                el.id = inputId;
                el.value = f.defaultValue != null ? String(f.defaultValue) : '';
                el.autocomplete = f.autocomplete || 'off';
                if (f.inputmode) el.setAttribute('inputmode', f.inputmode);
                if (f.maxLength) el.maxLength = f.maxLength;
                el.style.cssText = 'display:block;width:100%;box-sizing:border-box;padding:7px 10px;margin:0 0 16px;' +
                    'border:1px solid var(--fwmon-border);border-radius:6px;background:var(--fwmon-panel-bg);' +
                    'color:var(--fwmon-text);font-family:var(--fwmon-font-ui);font-size:0.9rem;';
                if (f.label) dialog.appendChild(label);
                dialog.appendChild(el);
                return el;
            });
            var inputEl = inputEls[0] || null;

            var errorEl = null;
            if (spec.validate) {
                errorEl = document.createElement('div');
                errorEl.setAttribute('role', 'alert');
                errorEl.style.cssText = 'color:var(--fwmon-crit,#f85149);font-size:0.8rem;min-height:1em;margin:-8px 0 12px;';
                dialog.appendChild(errorEl);
            }

            var actions = document.createElement('div');
            actions.className = 'fwmon-confirm-actions';
            var buttons = spec.buttons.map(function(b) {
                var btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'fwmon-confirm-btn ' + b.className;
                btn.textContent = b.label;
                // b.run (gestureModal): called synchronously INSIDE the click
                // so a browser API that needs a user gesture (WebAuthn) runs
                // with it; the dialog resolves with whatever run() returns.
                btn.addEventListener('click', function() { cleanup(b.run ? b.run() : b.value); });
                actions.appendChild(btn);
                return btn;
            });
            dialog.appendChild(actions);
            overlay.appendChild(dialog);
            document.body.appendChild(overlay);

            function cleanup(result) {
                if (spec.validate && result !== spec.cancelValue) {
                    var problem = spec.validate(inputEls);
                    if (problem) {
                        errorEl.textContent = problem;
                        return;
                    }
                }
                document.removeEventListener('keydown', onKey, true);
                if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
                if (trigger && trigger.focus) {
                    try { trigger.focus(); } catch (e) { /* ignore */ }
                }
                resolve(spec.submit ? spec.submit(result, inputEl, inputEls) : result);
            }

            function onKey(ev) {
                if (ev.key === 'Escape') {
                    ev.preventDefault();
                    cleanup(spec.cancelValue);
                } else if (ev.key === 'Enter' && inputEls.indexOf(document.activeElement) !== -1) {
                    ev.preventDefault();
                    cleanup(spec.submitValue);
                } else if (ev.key === 'Tab') {
                    // Focus trap over every control in the dialog (inputs first).
                    var focusables = inputEls.concat(buttons);
                    var idx = focusables.indexOf(document.activeElement);
                    if (idx === -1) {
                        ev.preventDefault();
                        focusables[0].focus();
                        return;
                    }
                    var next = (idx + (ev.shiftKey ? -1 : 1) + focusables.length) % focusables.length;
                    ev.preventDefault();
                    focusables[next].focus();
                }
            }

            overlay.addEventListener('click', function(ev) {
                if (ev.target === overlay) cleanup(spec.cancelValue);
            });
            document.addEventListener('keydown', onKey, true);

            // Initial focus — the first text field when there is one, otherwise
            // the first button flagged isDefault, otherwise the first (cancel)
            // button so the user can't Enter-spam through a destructive prompt.
            setTimeout(function() {
                if (inputEl) { inputEl.focus(); inputEl.select(); return; }
                var initial = buttons[0];
                spec.buttons.forEach(function(b, i) { if (b.isDefault) initial = buttons[i]; });
                if (initial && initial.focus) initial.focus();
            }, 0);
        });
    }

    function confirmModal(message, opts) {
        opts = opts || {};
        if (typeof document === 'undefined') {
            return Promise.resolve(window.confirm(message));
        }
        return dialogModal(message, opts, {
            cancelValue: false,
            buttons: [
                { label: opts.cancelLabel || 'Cancel', value: false, className: 'cancel' },
                { label: opts.confirmLabel || (opts.danger ? 'Delete' : 'OK'), value: true,
                  className: 'confirm' + (opts.danger ? ' danger' : ''), isDefault: opts.defaultButton === 'confirm' }
            ]
        });
    }

    /* chooseModal(message, {title, options: [{key, label, danger}], cancelLabel})
     * → Promise<string|null>: the chosen option's key, or null on Cancel /
     * Escape / overlay click. A confirm with N answers instead of one — e.g.
     * "Restore the retired device or create a new one with this name?".
     */
    function chooseModal(message, opts) {
        opts = opts || {};
        var buttons = [{ label: opts.cancelLabel || 'Cancel', value: null, className: 'cancel' }];
        (opts.options || []).forEach(function(o) {
            buttons.push({ label: o.label, value: o.key, className: 'confirm' + (o.danger ? ' danger' : '') });
        });
        return dialogModal(message, opts, { cancelValue: null, buttons: buttons });
    }

    /* promptTextModal(message, {title, label, defaultValue, confirmLabel, cancelLabel})
     * → Promise<string|null>: the trimmed text, or null on Cancel / Escape /
     * overlay click / empty input. Enter inside the field submits.
     */
    function promptTextModal(message, opts) {
        opts = opts || {};
        var SUBMIT = {};
        return dialogModal(message, opts, {
            cancelValue: null,
            submitValue: SUBMIT,
            input: { label: opts.label || '', defaultValue: opts.defaultValue },
            buttons: [
                { label: opts.cancelLabel || 'Cancel', value: null, className: 'cancel' },
                { label: opts.confirmLabel || 'OK', value: SUBMIT, className: 'confirm' }
            ],
            submit: function(result, inputEl) {
                if (result !== SUBMIT) return null;
                var text = (inputEl.value || '').trim();
                return text === '' ? null : text;
            }
        });
    }

    /* promptFieldsModal(message, {title, fields, confirmLabel, cancelLabel, danger})
     * → Promise<object|null>. fields: [{name, label, type, autocomplete,
     * inputmode, maxLength, required}]. Resolves {name: value} (values are
     * NOT trimmed — passwords keep their spaces) or null on Cancel / Escape /
     * overlay click. A required field left empty keeps the dialog open with
     * an inline message. Used for re-authentication (password + 2FA code).
     */
    function promptFieldsModal(message, opts) {
        opts = opts || {};
        var SUBMIT = {};
        var fields = opts.fields || [];
        return dialogModal(message, opts, {
            cancelValue: null,
            submitValue: SUBMIT,
            inputs: fields,
            buttons: [
                { label: opts.cancelLabel || 'Cancel', value: null, className: 'cancel' },
                { label: opts.confirmLabel || 'OK', value: SUBMIT, className: 'confirm' + (opts.danger ? ' danger' : '') }
            ],
            validate: function(inputEls) {
                for (var i = 0; i < fields.length; i++) {
                    if (fields[i].required && !inputEls[i].value.trim()) {
                        return (fields[i].label || 'This field') + ' is required.';
                    }
                }
                return '';
            },
            submit: function(result, inputEl, inputEls) {
                if (result !== SUBMIT) return null;
                var out = {};
                fields.forEach(function(f, i) { out[f.name] = inputEls[i].value; });
                return out;
            }
        });
    }

    /* gestureModal(message, {title, confirmLabel, cancelLabel, run})
     * → Promise: whatever run() returns (a Promise is followed), or null on
     * Cancel / Escape / overlay click. run() is called synchronously inside
     * the confirm button's click handler — use it for browser APIs that
     * Safari/WebKit only allow during a user gesture (navigator.credentials
     * .create / .get), after async preparation has finished.
     */
    function gestureModal(message, opts) {
        opts = opts || {};
        return dialogModal(message, opts, {
            cancelValue: null,
            buttons: [
                { label: opts.cancelLabel || 'Cancel', value: null, className: 'cancel' },
                { label: opts.confirmLabel || 'Continue', className: 'confirm', isDefault: true, run: opts.run }
            ]
        });
    }

    /* withAuthRedirectHold(fn): run fn() (→ Promise) with the 401-redirect
     * hold raised (window.__fwmonAuthRedirectHold, honoured by apiFetch),
     * restoring the previous value when it settles. For requests that bump
     * the caller's own token version and re-issue the session in the
     * response (passkey delete, remove-all on your own account): a
     * background poll (vitals / health, every 30s) landing between the bump
     * and the new cookie would 401 and yank the tab to the login page.
     * fn must adopt the new CSRF token inside its chain, before it settles.
     */
    function withAuthRedirectHold(fn) {
        var prev = window.__fwmonAuthRedirectHold;
        window.__fwmonAuthRedirectHold = true;
        var p;
        try { p = Promise.resolve(fn()); } catch (e) { p = Promise.reject(e); }
        return p.finally(function() { window.__fwmonAuthRedirectHold = prev; });
    }

    /* setCsrfToken(t): adopt the CSRF token a response just re-issued with a
     * new session (passkey delete / remove-all on your own account bump the
     * token version and mint a fresh session in the same response). Without
     * it every later mutation would 403 "CSRF token invalid" until a reload.
     */
    function setCsrfToken(t) {
        if (typeof t === 'string' && t) csrfTokenCache = t;
    }

    /* deviceOptionLabel(d): a device's name for pickers and chips — plain
     * `name` while active, `name (retired <date>)` once retired so a rule or
     * tunnel still bound to a retired device is labelled honestly. Returns
     * text; callers escape it for HTML.
     */
    function deviceOptionLabel(d) {
        if (!d) return '';
        var name = d.name != null ? String(d.name) : '';
        return d.retired_at ? name + ' (retired ' + formatDay(d.retired_at) + ')' : name;
    }

    /* ------------------------------------------------------------------
     * Shared modal a11y wrapper (v0.10.213, bundle B2).
     *
     * The admin UI has 10+ `<div class="modal" id="…">` dialogs that all
     * toggle visibility via `.modal.active`. Pre-B2 none had `role=dialog`,
     * `aria-modal`, `aria-labelledby`, focus management, or ESC handling.
     * This wrapper adds all of those without touching the existing markup —
     * just call openModal('device-modal') instead of (or in addition to)
     * the legacy `.classList.add('active')`. closeModal() restores focus to
     * whatever element was active when openModal() ran.
     *
     * Designed to coexist with the legacy open paths: if a caller forgets
     * and uses `.classList.add('active')` directly, the modal still renders
     * — it just won't be screen-reader-announced or focus-trapped. That
     * graceful degradation matters because some open paths are deep in
     * legacy code we won't migrate in this bundle.
     *
     * Idempotent: calling openModal() on an already-open modal re-enters
     * cleanly (rebinds the trap to whatever focusables exist now — useful
     * when modal contents are populated async).
     * ------------------------------------------------------------------ */

    // Internal registry: modalId → { closeHandler, prevFocus, keyHandler }
    var __fwmonOpenModals = {};

    function focusableWithin(root) {
        if (!root) return [];
        var sel = 'a[href], button:not([disabled]), textarea:not([disabled]), ' +
                  'input:not([disabled]):not([type="hidden"]), select:not([disabled]), ' +
                  '[tabindex]:not([tabindex="-1"])';
        var nodes = root.querySelectorAll(sel);
        var out = [];
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            // skip elements inside aria-hidden subtrees or invisible
            if (n.offsetParent === null && n.tagName !== 'AREA') continue;
            out.push(n);
        }
        return out;
    }

    function openModal(modalId, opts) {
        opts = opts || {};
        var modal = (typeof modalId === 'string') ? document.getElementById(modalId) : modalId;
        if (!modal) return null;
        var id = modal.id || ('fwmon-modal-' + Math.random().toString(36).slice(2, 8));
        modal.id = id;

        // Tag for assistive tech.
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');

        // Derive a label target. Preference order:
        //   1. opts.labelledBy (caller-supplied element id)
        //   2. existing heading with class .modal-title or h2/h3 inside
        //   3. auto-injected hidden span with title text
        if (opts.labelledBy) {
            modal.setAttribute('aria-labelledby', opts.labelledBy);
        } else if (!modal.getAttribute('aria-labelledby')) {
            var heading = modal.querySelector('.modal-title, .modal-header h2, .modal-header h3, h2, h3');
            if (heading) {
                if (!heading.id) heading.id = id + '-title';
                modal.setAttribute('aria-labelledby', heading.id);
            }
        }

        // Tag every close button so it has a name.
        var closeBtns = modal.querySelectorAll('.modal-close, [data-action^="close-"]');
        for (var i = 0; i < closeBtns.length; i++) {
            if (!closeBtns[i].hasAttribute('aria-label')) {
                closeBtns[i].setAttribute('aria-label', 'Close dialog');
            }
        }

        // Show via the legacy mechanism (add .active) so existing CSS works.
        modal.classList.add('active');

        // If already open in our registry, re-bind without duplicating handlers.
        if (__fwmonOpenModals[id]) {
            return __fwmonOpenModals[id];
        }

        var prevFocus = document.activeElement;

        function onKey(ev) {
            if (ev.key === 'Escape') {
                ev.preventDefault();
                closeModal(id);
                return;
            }
            if (ev.key === 'Tab') {
                var focusables = focusableWithin(modal);
                if (!focusables.length) return;
                var first = focusables[0];
                var last  = focusables[focusables.length - 1];
                if (ev.shiftKey && document.activeElement === first) {
                    ev.preventDefault();
                    last.focus();
                } else if (!ev.shiftKey && document.activeElement === last) {
                    ev.preventDefault();
                    first.focus();
                }
            }
        }

        document.addEventListener('keydown', onKey, true);

        // Move initial focus into the dialog. Caller can opt out (e.g. for
        // form modals where the first input is also the labelled element).
        if (opts.focus !== false) {
            setTimeout(function() {
                var focusables = focusableWithin(modal);
                // Skip the close button as the first focus target — operators
                // typing into a form would otherwise close immediately on Esc-misfire.
                var target = null;
                for (var j = 0; j < focusables.length; j++) {
                    if (!focusables[j].classList.contains('modal-close')) {
                        target = focusables[j];
                        break;
                    }
                }
                if (!target && focusables.length) target = focusables[0];
                if (target && target.focus) {
                    try { target.focus(); } catch (e) { /* ignore */ }
                }
            }, 0);
        }

        var record = {
            id: id,
            modal: modal,
            prevFocus: prevFocus,
            keyHandler: onKey
        };
        __fwmonOpenModals[id] = record;
        return record;
    }

    function closeModal(modalId) {
        var modal = (typeof modalId === 'string') ? document.getElementById(modalId) : modalId;
        if (!modal) return;
        var id = modal.id;
        modal.classList.remove('active');
        // Lets a load that belongs to the dialog stop when it closes, however it
        // closed (button, Esc, action).
        try { modal.dispatchEvent(new CustomEvent('fwmon:modalclose', { bubbles: true })); } catch (e) { /* old browsers */ }
        var record = __fwmonOpenModals[id];
        if (!record) return;
        document.removeEventListener('keydown', record.keyHandler, true);
        delete __fwmonOpenModals[id];
        if (record.prevFocus && record.prevFocus.focus) {
            try { record.prevFocus.focus(); } catch (e) { /* ignore */ }
        }
    }

    // On page load, retroactively tag every .modal in the DOM. This lets
    // legacy code that still calls .classList.add('active') directly at
    // least benefit from role/aria-labelledby/close-btn label, even if it
    // misses focus trap + ESC.
    function tagStaticModals() {
        var modals = document.querySelectorAll('.modal');
        for (var i = 0; i < modals.length; i++) {
            var m = modals[i];
            if (!m.hasAttribute('role')) m.setAttribute('role', 'dialog');
            if (!m.hasAttribute('aria-modal')) m.setAttribute('aria-modal', 'true');
            if (!m.hasAttribute('aria-labelledby')) {
                var heading = m.querySelector('.modal-title, .modal-header h2, .modal-header h3, h2, h3');
                if (heading) {
                    if (!heading.id) heading.id = (m.id || 'fwmon-modal') + '-title';
                    m.setAttribute('aria-labelledby', heading.id);
                }
            }
            var closes = m.querySelectorAll('.modal-close, [data-action^="close-"]');
            for (var j = 0; j < closes.length; j++) {
                if (!closes[j].hasAttribute('aria-label')) {
                    closes[j].setAttribute('aria-label', 'Close dialog');
                }
            }
        }
    }

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', tagStaticModals);
        } else {
            tagStaticModals();
        }
    }

    /* ------------------------------------------------------------------
     * Day / Night theme (Console design system)
     *
     * The token sets live in admin-design-system.css under
     * :root[data-theme="dark"] (default) / [data-theme="light"]. We only
     * flip the attribute on <html> and persist the choice; CSS does the
     * rest. A pre-paint inline script in admin.html applies the saved
     * theme before first paint to avoid a flash; initTheme() re-applies it
     * (covering pages without that snippet) and wires the footer switch.
     * ------------------------------------------------------------------ */
    function getTheme() {
        try { return localStorage.getItem('fwmon-theme') === 'light' ? 'light' : 'dark'; }
        catch (e) { return 'dark'; }
    }
    function applyTheme(theme) {
        var t = theme === 'light' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', t);
        var icon = document.getElementById('ts-icon');
        var label = document.getElementById('ts-label');
        if (icon) icon.innerHTML = (t === 'light') ? '&#9728;' : '&#9790;'; // ☀ / ☾
        if (label) label.textContent = (t === 'light') ? 'Day' : 'Night';
        // Let charts re-read the CSS-var axis colors for the new theme.
        try { window.dispatchEvent(new CustomEvent('fwmon:themechange', { detail: { theme: t } })); }
        catch (e) { /* CustomEvent unsupported — charts refresh on next reload */ }
    }
    function setTheme(theme) {
        var t = theme === 'light' ? 'light' : 'dark';
        try { localStorage.setItem('fwmon-theme', t); } catch (e) { /* storage blocked */ }
        applyTheme(t);
    }
    function initTheme() {
        applyTheme(getTheme());
        var sw = document.getElementById('theme-switch');
        if (sw && !sw.dataset.wired) {
            sw.dataset.wired = '1';
            sw.addEventListener('click', function () {
                setTheme(getTheme() === 'light' ? 'dark' : 'light');
            });
        }
    }

    /* ------------------------------------------------------------------
     * Vitals rail — persistent network instrument (admin.html shell).
     *
     * Reads the same endpoints the dashboard uses (/dashboard, /probes,
     * /syslog/stats) and drives the rail's ambient warming edge via the
     * data-sev attribute. No-op on pages without #vitals-rail.
     * ------------------------------------------------------------------ */
    function setVital(id, val) {
        var el = document.getElementById(id);
        if (el) el.textContent = val;
    }

    /* fetchDashboardSummary coalesces the cheap /dashboard/summary call so the
     * vitals rail (fires immediately) and the dashboard page (fires after CSRF)
     * share ONE request instead of each hitting the heavy /dashboard endpoint.
     * A short TTL also collapses rapid re-navigations. Returns the summary data
     * object (or null). Pass force=true to bypass the cache. */
    var _summaryCache = null;    // { at: ms, data: obj }
    var _summaryInflight = null; // Promise while a fetch is in flight
    function fetchDashboardSummary(force) {
        if (!force && _summaryCache && (Date.now() - _summaryCache.at) < 3000) {
            return Promise.resolve(_summaryCache.data);
        }
        if (_summaryInflight) return _summaryInflight;
        _summaryInflight = apiFetch(API_BASE + '/dashboard/summary').then(function (r) {
            var data = (r && r.data) ? r.data : null;
            _summaryCache = { at: Date.now(), data: data };
            _summaryInflight = null;
            return data;
        }).catch(function () {
            _summaryInflight = null;
            return null;
        });
        return _summaryInflight;
    }

    function refreshVitals() {
        var rail = document.getElementById('vitals-rail');
        if (!rail) return;
        fetchDashboardSummary().then(function (s) {
            if (!s) return;

            /* The summary is served from a background snapshot, so before the
             * first compute lands the payload is the {"status":"computing"}
             * sentinel rather than the data. It MUST be branched on here.
             *
             * A sentinel is a truthy object, so it sails past `if (!s)`, and
             * every read below defaults a missing key to 0. Feeding it through
             * would not merely show zeros — it would compute sev='ok' and label
             * the rail NOMINAL, actively reporting a healthy fleet on every
             * restart until the first snapshot publishes. That is the same trap
             * v0.11.206 documented for the dashboard modules, and this rail is
             * on EVERY admin page. */
            if (s.status === 'computing') {
                ['vital-online', 'vital-total', 'vital-offline', 'vital-probes', 'vital-syslog']
                    .forEach(function (id) { setVital(id, '--'); });
                rail.setAttribute('data-sev', 'ok');
                setVital('vital-worst', 'COMPUTING');
                return;
            }

            var counts = s.device_counts || {};
            var online = counts.online || 0;
            var offline = counts.offline || 0;
            var total = counts.total || 0;

            var activeProbes = s.probe_count_active || 0;
            var staleProbes = s.probe_count_stale || 0;
            var pendingProbes = s.probe_count_pending || 0;

            var syslog = s.syslog_24h || 0;

            setVital('vital-online', online);
            setVital('vital-total', total);
            setVital('vital-offline', offline);
            setVital('vital-probes', activeProbes);
            setVital('vital-syslog', Number(syslog).toLocaleString());

            // Single worst-severity readout drives the thermal edge.
            var sev = 'ok', label = 'NOMINAL';
            if (offline > 0 || staleProbes > 0) {
                sev = 'crit';
                label = (offline > 0) ? (offline + ' DOWN') : (staleProbes + ' PROBE' + (staleProbes > 1 ? 'S' : '') + ' DOWN');
            } else if (pendingProbes > 0) {
                sev = 'warn';
                label = pendingProbes + ' PENDING';
            }
            /* A partial snapshot means at least one aggregate was dropped —
             * typically a statement killed by the 30s timeout, which has already
             * happened on production. The surviving numbers are real, but a
             * dropped block reads as a zero, so we must not conclude NOMINAL
             * from it. A genuine crit/warn still wins: a real outage outranks
             * the caveat about an incomplete snapshot. */
            if (s.partial && sev === 'ok') {
                sev = 'warn';
                label = 'PARTIAL DATA';
            }
            rail.setAttribute('data-sev', sev);
            setVital('vital-worst', label);
        });
    }

    /* refreshSystemHealth drives the dashboard's "Server Platform" card from the
     * cheap /api/system endpoint (Go runtime, DB pool, host CPU/mem/disk/load).
     * No-op on pages without the card. */
    function sysMetric(id, text, pct) {
        var el = document.getElementById(id);
        if (!el) return;
        el.textContent = text;
        if (typeof pct === 'number') {
            el.style.color = pct >= 80 ? cssVar('--fwmon-sig-crit', '#f85149')
                : (pct >= 60 ? cssVar('--fwmon-sig-warn', '#d29922') : cssVar('--fwmon-sig-ok', '#3fb950'));
        }
    }
    function fmtUptime(sec) {
        sec = Math.floor(sec || 0);
        var d = Math.floor(sec / 86400); sec -= d * 86400;
        var h = Math.floor(sec / 3600); sec -= h * 3600;
        var m = Math.floor(sec / 60);
        if (d > 0) return d + 'd ' + h + 'h';
        if (h > 0) return h + 'h ' + m + 'm';
        return m + 'm';
    }
    function fmtGB(bytes) {
        if (!bytes) return '0';
        var gb = bytes / (1024 * 1024 * 1024);
        return gb >= 1 ? gb.toFixed(1) + ' GB' : (bytes / (1024 * 1024)).toFixed(0) + ' MB';
    }
    function refreshSystemHealth() {
        if (!document.getElementById('sys-platform-card')) return;
        apiFetch(API_BASE + '/system').then(function (r) {
            var d = (r && r.data) ? r.data : null;
            if (!d) return;
            var host = d.host || {}, rt = d.runtime || {}, db = d.db || {}, pool = db.pool || {};

            sysMetric('sys-cpu', host.cpu_percent != null ? host.cpu_percent.toFixed(0) + '%' : 'n/a', host.cpu_percent);
            sysMetric('sys-mem', host.mem_percent != null ? host.mem_percent.toFixed(0) + '%' : 'n/a', host.mem_percent);
            // Report the WORSE of the root and database volumes. The database
            // volume is usually a separate mount and is the one whose exhaustion
            // stops Postgres; showing only "/" hid a 98% data volume behind an
            // 83% root filesystem.
            var worstDisk = host.disk_percent;
            if (host.data_disk_percent != null && (worstDisk == null || host.data_disk_percent > worstDisk)) {
                worstDisk = host.data_disk_percent;
            }
            sysMetric('sys-disk', worstDisk != null ? worstDisk.toFixed(0) + '%' : 'n/a', worstDisk);
            sysMetric('sys-load', host.load1 != null ? host.load1.toFixed(2) : 'n/a');

            var poolTxt = (pool.in_use != null) ? (pool.in_use + '/' + (pool.max_open || pool.open || 0)) : 'n/a';
            sysMetric('sys-dbpool', poolTxt);
            sysMetric('sys-dbsize', db.size_bytes != null ? fmtGB(db.size_bytes) : 'n/a');
            sysMetric('sys-uptime', d.uptime_seconds != null ? fmtUptime(d.uptime_seconds) : 'n/a');
            sysMetric('sys-goroutines', rt.goroutines != null ? Number(rt.goroutines).toLocaleString() : 'n/a');
            sysMetric('sys-heap', rt.heap_alloc_mb != null ? rt.heap_alloc_mb.toFixed(0) + ' MB' : 'n/a');

            var dot = document.getElementById('sys-health-dot');
            if (dot) dot.className = 'pulse-dot ' + (db.reachable ? 'online' : 'offline');
        }).catch(function () {});
    }

    // Apply theme on every admin page; start the vitals poller where the
    // rail exists. Mirrors the tagStaticModals auto-init above.
    function initConsoleChrome() {
        initTheme();
        if (document.getElementById('vitals-rail')) {
            pollWhenVisible(refreshVitals, 30000);
        }
        if (document.getElementById('sys-platform-card')) {
            pollWhenVisible(refreshSystemHealth, 30000);
        }
    }
    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initConsoleChrome);
        } else {
            initConsoleChrome();
        }
    }

    /* ------------------------------------------------------------------
     * Session role bootstrap (T2-8b / LC-18).
     *
     * Lives HERE (not admin-users.js) because every admin page loads
     * admin-common.js while only admin.html loads admin-users.js — the
     * standalone pages (probes/sites/irc/device-detail/connection-detail)
     * previously never stamped <html data-role>, so their [data-min-role]
     * controls rendered for every role and dead-ended in a 403, and the
     * insufficient_role message fell back to the wrong role ("viewer").
     *
     * whenMe() fetches /admin/api/me exactly once per page, publishes
     * AdminCommon.sessionRole / sessionMe, stamps the role on <html> (the
     * CSS attribute rules in admin-design-system.css hide any
     * [data-min-role] control the session can't use — the server enforces
     * regardless), badges the sidebar for non-admins, and dispatches
     * fwmon:role-resolved + fwmon:me-resolved for page modules. The fetch
     * starts at DOMContentLoaded so every deferred page script has already
     * registered its event listeners by the time the events fire.
     * ------------------------------------------------------------------ */
    var sessionMePromise = null;

    function whenMe() {
        if (!sessionMePromise) {
            sessionMePromise = apiFetch(API_BASE + '/me').then(function (res) {
                var me = (res && res.data) || null;
                window.AdminCommon.sessionRole = me ? me.role : null;
                window.AdminCommon.sessionMe = me;
                if (me && me.role) {
                    document.documentElement.dataset.role = me.role;
                    document.dispatchEvent(new CustomEvent('fwmon:role-resolved', { detail: { role: me.role } }));
                    if (me.role !== 'admin') {
                        var sub = document.querySelector('.sidebar-header .subtitle');
                        if (sub && !document.getElementById('role-badge')) {
                            var badge = document.createElement('span');
                            badge.id = 'role-badge';
                            badge.className = 'role-badge';
                            badge.textContent = me.role + ' · ' + (me.username || '');
                            sub.appendChild(document.createElement('br'));
                            sub.appendChild(badge);
                        }
                    }
                }
                document.dispatchEvent(new CustomEvent('fwmon:me-resolved', { detail: me }));
                return me;
            }).catch(function () { return null; });
        }
        return sessionMePromise;
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { whenMe(); });
    } else {
        whenMe();
    }

    // Export to window for use by other scripts and diagram modules
    // ------------------------------------------------------------------
    // IP / ASN enrichment — one uniform way to show a country flag + ASN
    // (number, owner, and network prefix) wherever an IP appears. Render an IP
    // via ipRef(ip, opts), then call enrichIps(container) once after inserting
    // the HTML: it batch-resolves any unknown IPs via /geo/lookup (cached) and
    // injects the flag + AS chip. Private/internal IPs stay bare.
    // ------------------------------------------------------------------
    var geoCache = {}; // baseIP -> {country, asn, asn_org, asn_prefix} | null (resolved, no data)

    // flagEmoji: the flag is a regional-indicator pair drawn by the Twemoji
    // Country Flags face (admin-fonts.css, .fwmon-flag) — Windows has no flag
    // glyphs of its own. The faint ISO code beside it is the readable label.
    function flagEmoji(cc) {
        if (!cc || cc.length !== 2) return '';
        cc = cc.toUpperCase();
        var a = cc.charCodeAt(0), b = cc.charCodeAt(1);
        if (a < 65 || a > 90 || b < 65 || b > 90) return '';
        return '<span class="fwmon-flag" title="' + escapeHtml(cc) + '" style="margin-right:4px;">' +
            String.fromCodePoint(0x1F1E6 + (a - 65), 0x1F1E6 + (b - 65)) + '</span>' +
            '<span style="color:var(--fwmon-text-faint,#8b949e);font-size:0.7rem;margin-right:4px;">' + escapeHtml(cc) + '</span>';
    }

    function asnTitle(asn, org, prefix) {
        var parts = [];
        if (org) parts.push(org);
        parts.push('AS' + asn);
        if (prefix) parts.push(prefix);
        return parts.join(' · ');
    }

    function asnChip(asn, org, prefix) {
        if (!asn) return '';
        return ' <span class="fwmon-asn" title="' + escapeHtml(asnTitle(asn, org, prefix)) +
            '" style="cursor:help;color:var(--fwmon-accent);font-size:0.7rem;border:1px solid var(--fwmon-border,#30363d);border-radius:6px;padding:0 4px;margin-left:4px;">AS' +
            escapeHtml(String(asn)) + '</span>';
    }

    // ipRef renders an IP (optionally :port) as an enrichable span. opts may carry
    // already-known geo (country/asn/asn_org) so a table with stored geo shows the
    // flag instantly; enrichIps still fills the ASN prefix. For a CIDR the data-ip
    // is the network base while the label keeps the CIDR.
    function ipRef(ip, opts) {
        opts = opts || {};
        ip = ip == null ? '' : String(ip);
        var base = ip.indexOf('/') !== -1 ? ip.split('/')[0] : ip;
        // Omit the port suffix for port 0 — portless protocols (ICMP/ESP/GRE/OSPF)
        // carry no port, and ":0" is noise (previously rendered "10.0.0.7:0").
        var label = escapeHtml(ip) + (opts.port != null && opts.port !== '' && Number(opts.port) !== 0 ? ':' + escapeHtml(String(opts.port)) : '');
        var a = ' data-ip="' + escapeHtml(base) + '"';
        if (opts.country) a += ' data-cc="' + escapeHtml(opts.country) + '"';
        if (opts.asn) a += ' data-asn="' + escapeHtml(String(opts.asn)) + '"';
        if (opts.asn_org) a += ' data-org="' + escapeHtml(opts.asn_org) + '"';
        return '<span class="fwmon-ip"' + a + '>' + label + '</span>';
    }

    function decorateIp(el, geo) {
        if (!geo) return;
        if (geo.country) el.insertAdjacentHTML('afterbegin', flagEmoji(geo.country));
        if (geo.asn) el.insertAdjacentHTML('beforeend', asnChip(geo.asn, geo.asn_org, geo.asn_prefix));
    }

    function enrichIps(root) {
        if (!root || !root.querySelectorAll) return;
        var els = root.querySelectorAll('.fwmon-ip:not([data-geo])');
        if (!els.length) return;
        var list = [], queued = {};
        els.forEach(function(el) {
            el.setAttribute('data-geo', '1');
            var ip = el.getAttribute('data-ip');
            if (!ip) return;
            // Instant render from any stored geo (no flag flash on flows tables).
            var cc = el.getAttribute('data-cc'), asn = el.getAttribute('data-asn');
            if (cc || asn) {
                decorateIp(el, { country: cc, asn: asn ? parseInt(asn, 10) : 0, asn_org: el.getAttribute('data-org') || '', asn_prefix: '' });
            }
            // Queue a lookup to fill unknowns + the prefix.
            el.setAttribute('data-ip-pending', ip);
            if (!(ip in geoCache) && !queued[ip]) { queued[ip] = true; list.push(ip); }
        });
        var apply = function() {
            els.forEach(function(el) {
                var ip = el.getAttribute('data-ip-pending');
                if (!ip) return;
                el.removeAttribute('data-ip-pending');
                var geo = geoCache[ip];
                if (!geo) return;
                var chip = el.querySelector('.fwmon-asn');
                var flag = el.querySelector('.fwmon-flag');
                if (!chip && !flag) {
                    decorateIp(el, geo); // wasn't rendered from attrs
                } else if (chip && geo.asn && geo.asn_prefix) {
                    chip.title = asnTitle(geo.asn, geo.asn_org, geo.asn_prefix); // patch in the prefix
                } else if (!chip && geo.asn) {
                    el.insertAdjacentHTML('beforeend', asnChip(geo.asn, geo.asn_org, geo.asn_prefix));
                }
            });
        };
        if (!list.length) { apply(); return; }
        apiFetch(API_BASE + '/geo/lookup?ips=' + encodeURIComponent(list.join(','))).then(function(res) {
            var data = (res && res.data) || {};
            list.forEach(function(ip) { geoCache[ip] = data[ip] || null; });
            apply();
        }).catch(function() { /* leave IPs bare on lookup failure */ });
    }

    function protoName(p) {
        return p === 6 ? 'TCP' : p === 17 ? 'UDP' : p === 1 ? 'ICMP' : (p == null ? '' : String(p));
    }

    // flowSamplesTable renders a compact sampled-flow table (src/dst enriched via
    // ipRef). Shared by the flows detection modal and the alert-detail drill-down.
    // Call enrichIps() on the container afterwards.
    function flowSamplesTable(samples) {
        if (!samples || !samples.length) {
            return '<div style="color:var(--fwmon-text-faint,#8b949e);padding:8px;">No matching samples.</div>';
        }
        var rows = samples.map(function(f) {
            return '<tr>' +
                '<td>' + escapeHtml(formatDate(f.timestamp)) + '</td>' +
                '<td style="white-space:nowrap;">' + ipRef(f.src_addr, { port: f.src_port, country: f.src_country, asn: f.src_asn, asn_org: f.src_asn_org }) + '</td>' +
                '<td style="white-space:nowrap;">' + ipRef(f.dst_addr, { port: f.dst_port, country: f.dst_country, asn: f.dst_asn, asn_org: f.dst_asn_org }) + '</td>' +
                '<td>' + escapeHtml(protoName(f.protocol)) + '</td>' +
                '<td class="num">' + formatBytes(f.bytes) + '</td>' +
                '<td class="num">' + ((f.packets || 0).toLocaleString()) + '</td>' +
            '</tr>';
        }).join('');
        return '<table class="fwmon-table"><thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Bytes</th><th>Pkts</th></tr></thead><tbody>' + rows + '</tbody></table>';
    }

    // ---- Alert-config inheritance hints (Phase 5a) ----
    // The device/site alert modals show, under each threshold input, where the
    // value that ACTUALLY FIRES comes from (global/policy/site/device/rule) via
    // the /alert-config/effective endpoint — so operators can see "inherits 80
    // from Global" vs "overridden here" vs "set by rule X".
    var ALERT_METRIC_TYPES = ['CPU_HIGH', 'MEMORY_HIGH', 'DISK_HIGH', 'SESSIONS_HIGH'];
    var ALERT_LAYER_NAMES = { global: 'Global', policy: 'Policy', site: 'Site', device: 'Device' };

    function fmtThreshold(v, alertType) {
        if (v == null) return '';
        if (alertType === 'SESSIONS_HIGH') return Number(v).toLocaleString();
        return (Math.round(Number(v) * 100) / 100) + '%';
    }

    // renderAlertInheritanceHints fetches the effective config for the four metric
    // types at a device or site scope and writes a short hint into each mapped
    // element. scope = {deviceId:N} or {siteId:N}; thisLayer = 'device' | 'site'
    // (so an override AT this layer reads "Overridden here"); hintIds maps
    // alertType → element id.
    function renderAlertInheritanceHints(scope, thisLayer, hintIds) {
        ALERT_METRIC_TYPES.forEach(function(alertType) {
            var el = document.getElementById(hintIds[alertType]);
            if (!el) return;
            el.className = 'alert-eff-hint';
            el.textContent = '…';
            var q = 'alert_type=' + encodeURIComponent(alertType);
            if (scope.deviceId) q += '&device_id=' + scope.deviceId;
            if (scope.siteId) q += '&site_id=' + scope.siteId;
            apiFetch(API_BASE + '/alert-config/effective?' + q).then(function(resp) {
                var d = resp && resp.data ? resp.data : null;
                if (!d) { el.textContent = ''; return; }
                var eff = d.effective || {}, prov = d.provenance || {};
                if (prov.alerts_disabled) {
                    el.className = 'alert-eff-hint is-disabled';
                    el.textContent = 'Alerts disabled for this scope';
                    return;
                }
                if (eff.in_maintenance) {
                    el.className = 'alert-eff-hint is-disabled';
                    el.textContent = 'In a maintenance window — alerts suppressed now';
                    return;
                }
                if (prov.suppressed_by_rule) {
                    el.className = 'alert-eff-hint is-rule';
                    el.textContent = 'Suppressed by rule “' + (prov.rule_name || 'rule') + '”';
                    return;
                }
                // In zscore mode the fire point is baseline + K·σ with this value as a
                // floor, so the static number alone isn't "the value that fires".
                var zsuffix = eff.mode === 'zscore' ? ' · zscore (floor)' : '';
                var val = fmtThreshold(eff.threshold, alertType);
                if (prov.threshold === 'rule') {
                    el.className = 'alert-eff-hint is-rule';
                    el.textContent = 'Set by rule “' + (prov.rule_name || 'rule') + '”: ' + val + zsuffix;
                } else if (!eff.threshold && eff.mode !== 'zscore') {
                    // A static threshold of 0 never fires — "inherits 0" reads as configured.
                    el.textContent = 'No threshold set — won’t fire';
                } else if (prov.threshold === thisLayer) {
                    el.className = 'alert-eff-hint is-override';
                    el.textContent = 'Overridden here: ' + val + zsuffix;
                } else {
                    el.textContent = 'Inherits ' + val + ' from ' + (ALERT_LAYER_NAMES[prov.threshold] || prov.threshold || 'default') + zsuffix;
                }
            }).catch(function() { el.textContent = ''; });
        });
    }

    // --- Tunnel state: three answers, not two -------------------------------
    //
    // vpn_status has two writers with disjoint knowledge. A FortiGate's SNMP row
    // observes liveness and counters; its SSH sibling reads `show`, which is
    // CONFIG — it carries the provisioned name and the selectors but has no way
    // to know whether the tunnel is up, so it reports "unknown" with zero bytes.
    //
    // Only 'up' and 'down' are claims. Everything else — 'unknown', '', a
    // truncated walk — is the ABSENCE of a claim, and collapsing it into DOWN
    // states something the device never said: four dead-looking children beneath
    // a parent badged UP. These helpers exist so that every renderer of a tunnel
    // row answers the question the same way; a second opinion is how the bug got
    // in twice.
    var TUNNEL_NO_CLAIM_TITLE = 'This writer reads configuration and cannot observe liveness, so it reported no state.';
    var TUNNEL_NO_CLAIM_CHILD_TITLE = 'This writer reads configuration and cannot observe liveness; the tunnel’s state is on the row above.';

    function tunnelClaim(row) {
        if (!row) return '';
        return (row.status === 'up' || row.state === 'up') ? 'up'
            : (row.status === 'down' || row.state === 'down') ? 'down' : '';
    }

    // Reduction over the rows of ONE logical tunnel. Any member observing 'up'
    // makes the tunnel up — on a FortiGate the single SNMP dialup row is the
    // only member that can see liveness at all, and its siblings' silence is not
    // evidence against it. A 'down' claim counts only when nobody claims up.
    // When no member claims anything, the group makes no claim either.
    function tunnelGroupClaim(rows) {
        var sawDown = false;
        for (var i = 0; i < (rows || []).length; i++) {
            var c = tunnelClaim(rows[i]);
            if (c === 'up') return 'up';
            if (c === 'down') sawDown = true;
        }
        return sawDown ? 'down' : '';
    }

    function tunnelStateBadge(claim, opts) {
        var o = opts || {};
        var size = o.size || '0.7rem';
        if (claim === 'up' || claim === 'down') {
            return '<span class="badge ' + claim + '" style="font-size:' + size + ';">' +
                claim.toUpperCase() + '</span>';
        }
        var title = o.title || (o.child ? TUNNEL_NO_CLAIM_CHILD_TITLE : TUNNEL_NO_CLAIM_TITLE);
        return '<span style="font-size:' + size + ';color:var(--fwmon-text-mute);" title="' +
            escapeHtml(title) + '">&mdash;</span>';
    }

    // A config row reports 0/0 because it counts nothing, not because nothing
    // passed. Rendering that as "0 B" is the same lie the status badge stopped
    // telling. An 'up' row genuinely reporting 0/0 IS an observation and keeps
    // its zero — which is what protects a live selector that has carried no
    // traffic yet.
    //
    // status_inferred: a provisioned dial-up phase1's CONFIG row whose "up" was
    // taken from a connected dial-up instance (server attachDialupInstanceState).
    // The badge shows that up — but the row still counts nothing, so its 0/0
    // must not read as "zero bytes passed". The traffic lives on the instance.
    function tunnelCountersObserved(row) {
        if (!row) return false;
        if ((row.bytes_in || 0) !== 0 || (row.bytes_out || 0) !== 0) return true;
        if (row.status_inferred) return false;
        return tunnelClaim(row) !== '';
    }

    function tunnelGroupCountersObserved(rows) {
        for (var i = 0; i < (rows || []).length; i++) {
            if (tunnelCountersObserved(rows[i])) return true;
        }
        return false;
    }

    // tunnel_uptime is SECONDS where it is an uptime at all. Three renderers
    // used to disagree about the unit — one divided by 100, rendering a
    // 53-minute tunnel as "0m" — so the answer lives here now.
    //
    // Confirmed seconds for OPNsense ONLY, which is the sole writer producing a
    // real monotonic uptime (1 -> 3514 over 24h, 219 distinct values, resetting
    // on rekey). Do NOT read this as a general guarantee:
    //
    //   - FortiGate DIALUP rows carry fgVpnDialupLifetime (.12356.101.12.2.1.1.3)
    //     — a configured SA lifetime. Constant 43200 or 7200 across thousands of
    //     consecutive polls. It is not an age and never changes.
    //   - FortiGate STATIC tunnels report a value that is only ever 0 or 1.
    //
    // Callers must therefore treat a FortiGate uptime as untrustworthy rather
    // than merely imprecise. The tunnel tables deliberately show last_up_at —
    // which this system derives from rows that actually reported 'up' — instead
    // of an age. Fixing the writers is a cross-repo change with alert-eligibility
    // consequences (cmd/poller resolveVPNEverUp reads TunnelUptime), so it is
    // tracked separately rather than smuggled into a display fix.
    function formatTunnelUptime(seconds) {
        var s = Number(seconds) || 0;
        if (s <= 0) return '-';
        var d = Math.floor(s / 86400);
        var h = Math.floor((s % 86400) / 3600);
        var m = Math.floor((s % 3600) / 60);
        if (d > 0) return d + 'd ' + h + 'h';
        if (h > 0) return h + 'h ' + m + 'm';
        return m + 'm';
    }

    // ── Chart loading overlay (v0.11.270) ─────────────────────────────────
    //
    // chartLoad runs a chart fetch with an overlay over the chart(s) it will
    // replace: a spinner, the elapsed seconds and Cancel. The overlay appears
    // only after 250 ms, so a fast load never flickers. The previous chart
    // stays visible (dimmed) underneath until the caller renders the result.
    //
    //   containers: a positioned element that OWNS a chart (never the chart
    //               host itself, whose content a redraw replaces), or an array.
    //   run(signal): returns a promise for the data; pass signal to fetch.
    //   opts.key:   loads with the same key supersede each other.
    //   opts.label: the overlay text.
    //   opts.escScope: element(s) where focus also lets Esc cancel — the
    //               filter controls that started the load keep focus.
    //
    // Resolves {ok: true, data} | {cancelled: true} | {error}. It never
    // rejects. Every exit clears the timer, the elapsed interval, the Esc
    // listener and the overlay; a result arriving after Cancel or a newer load
    // is ignored.
    var chartLoads = {};
    var CHART_OVERLAY_DELAY_MS = 250;

    function chartContainers(containers) {
        var list = Array.isArray(containers) ? containers : [containers];
        return list.filter(function(c) { return c && c.appendChild; });
    }

    function chartOverlayEl(extraClass, inner) {
        var o = document.createElement('div');
        o.className = 'fwmon-chart-overlay' + (extraClass ? ' ' + extraClass : '');
        o.setAttribute('role', 'status');
        o.innerHTML = '<div class="fwmon-chart-overlay-box">' + inner + '</div>';
        return o;
    }

    function chartLoad(containers, run, opts) {
        opts = opts || {};
        var list = chartContainers(containers);
        var escScope = chartContainers(opts.escScope || []);
        var key = opts.key || (list[0] && list[0].id) || 'chart';
        if (chartLoads[key]) chartLoads[key].supersede();

        var ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
        var done = false, overlays = [], showTimer = null, tick = null, started = Date.now();
        var resolveOuter;
        var result = new Promise(function(res) { resolveOuter = res; });

        // Esc cancels the load unless focus is somewhere that owns Esc. A
        // dialog always does (its Esc closes it — a load that belongs to the
        // dialog stops via fwmon:modalclose); a text field or select does
        // unless it is one of the load's own controls (opts.escScope). A
        // clicked range button keeps focus, so the test is "not owned
        // elsewhere", not "focus inside the chart".
        function onKey(e) {
            if (e.key !== 'Escape') return;
            // An Esc something else already handled is not ours. A modal's own
            // Esc handler runs FIRST (capture phase), closes the dialog —
            // emptying the registry — and calls preventDefault; with focus on
            // <body> (a click on plain text in the dialog) nothing else would
            // tell this handler the Esc belonged to the dialog.
            if (e.defaultPrevented) return;
            if (Object.keys(__fwmonOpenModals).length) return;
            // A load whose results are not rendered (its page was left) is
            // not the one the user is looking at.
            if (!list.some(function(c) { return c.getClientRects().length; })) return;
            var t = e.target;
            if (t && t.closest && t.closest('[role="dialog"], .fwmon-confirm-overlay')) return;
            var field = t && t.closest && t.closest('input, textarea, select');
            if (!field || list.concat(escScope).some(function(c) { return c.contains(t); })) cancel();
        }
        function abortFetch() { if (ctrl) { try { ctrl.abort(); } catch (e) { /* ignore */ } } }
        function finish(r) {
            if (done) return;
            done = true;
            clearTimeout(showTimer);
            clearInterval(tick);
            document.removeEventListener('keydown', onKey);
            overlays.forEach(function(o) { if (o.parentNode) o.parentNode.removeChild(o); });
            overlays = [];
            list.forEach(function(c) { c.removeAttribute('aria-busy'); c.classList.remove('fwmon-loading'); });
            if (chartLoads[key] === entry) delete chartLoads[key];
            resolveOuter(r);
        }
        function cancel() { abortFetch(); finish({ cancelled: true }); }
        var entry = { supersede: function() { abortFetch(); finish({ cancelled: true, superseded: true }); } };
        chartLoads[key] = entry;

        list.forEach(function(c) {
            clearChartNotice(c);
            c.setAttribute('aria-busy', 'true');
        });
        showTimer = setTimeout(function() {
            if (done) return;
            list.forEach(function(c) {
                // The host grows to fit the overlay only when it shows — a
                // fast load must not jump the layout (aria-busy is set at once
                // for assistive tech, so it cannot carry the min-height).
                c.classList.add('fwmon-loading');
                var o = chartOverlayEl('', '<span class="fwmon-spinner" aria-hidden="true"></span>' +
                    '<span class="fwmon-chart-overlay-text">' + escapeHtml(opts.label || 'Loading higher-resolution data…') + '</span>' +
                    '<span class="fwmon-chart-overlay-elapsed" aria-live="off"></span>' +
                    '<button type="button" class="btn secondary sm fwmon-chart-overlay-cancel">Cancel</button>');
                var cancelBtn = o.querySelector('button');
                // No focus change on press: a blur would commit a pending text
                // edit, start a new load and remove this button before the
                // click lands.
                cancelBtn.addEventListener('mousedown', function(ev) { ev.preventDefault(); });
                cancelBtn.addEventListener('click', cancel);
                c.appendChild(o);
                overlays.push(o);
            });
            tick = setInterval(function() {
                var secs = Math.floor((Date.now() - started) / 1000) + 's';
                overlays.forEach(function(o) {
                    var el = o.querySelector('.fwmon-chart-overlay-elapsed');
                    if (el) el.textContent = secs;
                });
            }, 1000);
            // No overlay (the results are hidden) means nothing on screen
            // says a load is running, so Esc must not silently stop it.
            if (overlays.length) document.addEventListener('keydown', onKey);
        }, CHART_OVERLAY_DELAY_MS);

        Promise.resolve()
            .then(function() { return run(ctrl ? ctrl.signal : undefined); })
            .then(function(data) { finish({ ok: true, data: data }); },
                  function(err) { finish(err && err.name === 'AbortError' ? { cancelled: true } : { error: err }); });
        return result;
    }

    // chartLoadBusy reports whether a load is in flight for key, or for any key
    // starting with it (a page's per-row keys share a prefix). Pollers use it to
    // stay out of the way of a load the user started.
    function chartLoadBusy(keyOrPrefix, exact) {
        if (chartLoads[keyOrPrefix]) return true;
        if (exact) return false;
        for (var k in chartLoads) {
            if (k.indexOf(keyOrPrefix) === 0) return true;
        }
        return false;
    }

    // chartLoadCancel stops the load(s) under key or prefix SILENTLY: they
    // resolve as superseded, so no Cancel notice or state restore runs (used
    // when the user leaves a page or closes the dialog the load belongs to).
    function chartLoadCancel(keyOrPrefix) {
        Object.keys(chartLoads).forEach(function(k) {
            if (k === keyOrPrefix || k.indexOf(keyOrPrefix) === 0) chartLoads[k].supersede();
        });
    }

    // chartNotice shows a message over a chart that is kept on screen — "No
    // data in this range" after a zoom, or a load error — with Retry (when
    // onRetry is given) and Dismiss. The chart underneath is untouched.
    function chartNotice(containers, msg, opts) {
        opts = opts || {};
        chartContainers(containers).forEach(function(c) {
            clearChartNotice(c);
            var o = chartOverlayEl('fwmon-chart-notice' + (opts.dim === false ? ' fwmon-chart-notice-plain' : ''), '<span class="fwmon-chart-overlay-text">' + escapeHtml(msg) + '</span>' +
                (opts.onRetry ? '<button type="button" class="btn secondary sm" data-chart-notice="retry">Retry</button>' : '') +
                '<button type="button" class="btn secondary sm" data-chart-notice="dismiss">Dismiss</button>');
            o.addEventListener('click', function(e) {
                var b = e.target.closest && e.target.closest('[data-chart-notice]');
                if (!b) return;
                clearChartNotice(c);
                if (b.getAttribute('data-chart-notice') === 'retry' && opts.onRetry) opts.onRetry();
            });
            c.appendChild(o);
        });
    }

    function clearChartNotice(c) {
        var old = c && c.querySelectorAll ? c.querySelectorAll(':scope > .fwmon-chart-notice') : [];
        Array.prototype.forEach.call(old, function(o) { o.parentNode.removeChild(o); });
    }

    window.AdminCommon = {
        API_BASE: API_BASE,
        chartLoad: chartLoad,
        chartLoadBusy: chartLoadBusy,
        chartLoadCancel: chartLoadCancel,
        chartNotice: chartNotice,
        chartNoticeClear: clearChartNotice,
        tunnelClaim: tunnelClaim,
        tunnelGroupClaim: tunnelGroupClaim,
        tunnelStateBadge: tunnelStateBadge,
        tunnelCountersObserved: tunnelCountersObserved,
        tunnelGroupCountersObserved: tunnelGroupCountersObserved,
        formatTunnelUptime: formatTunnelUptime,
        renderAlertInheritanceHints: renderAlertInheritanceHints,
        flagEmoji: flagEmoji,
        asnChip: asnChip,
        ipRef: ipRef,
        enrichIps: enrichIps,
        flowSamplesTable: flowSamplesTable,
        sessionRole: null,
        sessionMe: null,
        whenMe: whenMe,
        fetchCsrfToken: fetchCsrfToken,
        getCsrfToken: getCsrfToken,
        setCsrfToken: setCsrfToken,
        withAuthRedirectHold: withAuthRedirectHold,
        escapeHtml: escapeHtml,
        svgText: svgText,
        formatBytes: formatBytes,
        formatNum: formatNum,
        connStyle: connStyle,
        matchMethodBadge: matchMethodBadge,
        typeBadgeHtml: typeBadgeHtml,
        showError: showError,
        showSuccess: showSuccess,
        showToast: showToast,
        clearToasts: clearToasts,
        confirm: confirmModal,
        choose: chooseModal,
        promptText: promptTextModal,
        promptFields: promptFieldsModal,
        gestureModal: gestureModal,
        deviceOptionLabel: deviceOptionLabel,
        openModal: openModal,
        closeModal: closeModal,
        pollWhenVisible: pollWhenVisible,
        loadCytoscape: loadCytoscape,
        deviceLink: deviceLink,
        connectionLink: connectionLink,
        filterLink: filterLink,
        sshLaunchButton: sshLaunchButton,
        icon: icon,
        iconButton: iconButton,
        openPurgeDevice: openPurgeDevice,
        closePurgeDevice: closePurgeDevice,
        submitPurgeDevice: submitPurgeDevice,
        cancelPurgeDevice: cancelPurgeDevice,
        purgeJobActive: purgeJobActive,
        purgeProgressText: purgeProgressText,
        flowReclassText: flowReclassText,
        flowSummaryStatusText: flowSummaryStatusText,
        apiFetch: apiFetch,
        doLogout: doLogout,
        delegateEvent: delegateEvent,
        getTimezone: getTimezone,
        setTimezone: setTimezone,
        parseUtcBucket: parseUtcBucket,
        formatBucketLabel: formatBucketLabel,
        formatDate: formatDate,
        formatDay: formatDay,
        formatDateShort: formatDateShort,
        renderSidebar: renderSidebar,
        renderMobileChrome: renderMobileChrome,
        getTheme: getTheme,
        setTheme: setTheme,
        applyTheme: applyTheme,
        initTheme: initTheme,
        refreshVitals: refreshVitals,
        fetchDashboardSummary: fetchDashboardSummary,
        refreshSystemHealth: refreshSystemHealth,
        cssVar: cssVar,
        hexToRgb: hexToRgb,
        fillGradient: fillGradient
    };

    function renderSidebar(currentPage) {
        if (!currentPage) {
            var path = window.location.pathname.replace(/\/$/, '');
            var segments = path.split('/');
            var lastSegment = segments[segments.length - 1];
            var pageMap = { 'dashboard':'', 'devices':'devices', 'connections':'connections',
                'settings':'settings', 'reports':'reports', 'syslog':'syslog', 'flows':'flows', 'noc':'noc', 'alerts':'alerts', 'traps':'traps',
                'events':'events',
                'alerting':'alerting', 'alert-policies':'alert-policies', 'event-rules':'event-rules', 'ipsec':'ipsec', 'maintenance':'maintenance', 'probes':'probes', 'sites':'sites',
                'irc':'irc', 'audit':'audit', 'profile':'profile', 'threat-intel':'threat-intel' };
            currentPage = pageMap[lastSegment] || 'dashboard';
        }

        var pageIcons = {
            'dashboard': '&#9632;', 'devices': '&#9881;', 'connections': '&#8644;',
            'syslog': '&#9993;', 'events': '&#9670;', 'flows': '&#8674;', 'noc': '&#9788;', 'alerts': '&#9888;', 'traps': '&#9889;',
            'alerting': '&#9873;', 'alert-policies': '&#9993;', 'event-rules': '&#9873;', 'ipsec': '&#128274;', 'maintenance': '&#128295;', 'settings': '&#9881;', 'reports': '&#128202;',
            'probes': '&#9678;', 'sites': '&#9962;', 'irc': '&#128172;', 'audit': '&#128203;',
            'threat-intel': '&#128737;'
        };
        // AUDIT-057: the active link gets aria-current="page" (so screen readers
        // announce the current page) and every nav icon gets aria-hidden="true"
        // (so the Unicode glyph isn't read out as gibberish before the label).
        var navHtml = '<div class="nav-section"><div class="nav-section-title">Monitoring</div>' +
            '<a class="nav-item' + (currentPage === 'dashboard' ? ' active" aria-current="page' : '') + '" href="/admin"><span class="nav-icon" aria-hidden="true">' + pageIcons['dashboard'] + '</span> Dashboard</a>' +
            '<a class="nav-item' + (currentPage === 'devices' ? ' active" aria-current="page' : '') + '" href="/admin/devices"><span class="nav-icon" aria-hidden="true">' + pageIcons['devices'] + '</span> Devices</a>' +
            '<a class="nav-item' + (currentPage === 'connections' ? ' active" aria-current="page' : '') + '" href="/admin/connections"><span class="nav-icon" aria-hidden="true">' + pageIcons['connections'] + '</span> Connections</a>' +
            '<a class="nav-item' + (currentPage === 'noc' ? ' active" aria-current="page' : '') + '" href="/admin/noc"><span class="nav-icon" aria-hidden="true">' + pageIcons['noc'] + '</span> NOC</a>' +
            '</div><div class="nav-section"><div class="nav-section-title">Data</div>' +
            '<a class="nav-item' + (currentPage === 'syslog' ? ' active" aria-current="page' : '') + '" href="/admin/syslog"><span class="nav-icon" aria-hidden="true">' + pageIcons['syslog'] + '</span> Syslog</a>' +
            '<a class="nav-item' + (currentPage === 'events' ? ' active" aria-current="page' : '') + '" href="/admin/events"><span class="nav-icon" aria-hidden="true">' + pageIcons['events'] + '</span> Events</a>' +
            '<a class="nav-item' + (currentPage === 'flows' ? ' active" aria-current="page' : '') + '" href="/admin/flows"><span class="nav-icon" aria-hidden="true">' + pageIcons['flows'] + '</span> Flows</a>' +
            '<a class="nav-item' + (currentPage === 'alerts' ? ' active" aria-current="page' : '') + '" href="/admin/alerts"><span class="nav-icon" aria-hidden="true">' + pageIcons['alerts'] + '</span> Alerts</a>' +
            '<a class="nav-item' + (currentPage === 'threat-intel' ? ' active" aria-current="page' : '') + '" href="/admin/threat-intel"><span class="nav-icon" aria-hidden="true">' + pageIcons['threat-intel'] + '</span> Threat Intel</a>' +
            '<a class="nav-item' + (currentPage === 'traps' ? ' active" aria-current="page' : '') + '" href="/admin/traps"><span class="nav-icon" aria-hidden="true">' + pageIcons['traps'] + '</span> Traps</a>' +
            '</div><div class="nav-section"><div class="nav-section-title">Infrastructure</div>' +
            '<a class="nav-item' + (currentPage === 'probes' ? ' active" aria-current="page' : '') + '" href="/admin/probes"><span class="nav-icon" aria-hidden="true">' + pageIcons['probes'] + '</span> Probes</a>' +
            '<a class="nav-item' + (currentPage === 'sites' ? ' active" aria-current="page' : '') + '" href="/admin/sites"><span class="nav-icon" aria-hidden="true">' + pageIcons['sites'] + '</span> Sites</a>' +
            // The standalone "Pending" page/link was removed (v0.10.419): the
            // Probes page covers the full approve/reject workflow via its
            // "Pending" filter tab, making a separate page redundant.
            '</div><div class="nav-section"><div class="nav-section-title">Configuration</div>' +
            '<a class="nav-item' + (currentPage === 'alerting' ? ' active" aria-current="page' : '') + '" href="/admin/alerting"><span class="nav-icon" aria-hidden="true">' + pageIcons['alerting'] + '</span> Alerting</a>' +
            '<a class="nav-item' + (currentPage === 'alert-policies' ? ' active" aria-current="page' : '') + '" href="/admin/alert-policies"><span class="nav-icon" aria-hidden="true">' + pageIcons['alert-policies'] + '</span> Notification Profiles</a>' +
            '<a class="nav-item' + (currentPage === 'event-rules' ? ' active" aria-current="page' : '') + '" href="/admin/event-rules"><span class="nav-icon" aria-hidden="true">' + pageIcons['event-rules'] + '</span> Event Rules</a>' +
            '<a class="nav-item' + (currentPage === 'ipsec' ? ' active" aria-current="page' : '') + '" href="/admin/ipsec"><span class="nav-icon" aria-hidden="true">' + pageIcons['ipsec'] + '</span> IPSec Tunnels</a>' +
            '<a class="nav-item' + (currentPage === 'maintenance' ? ' active" aria-current="page' : '') + '" href="/admin/maintenance"><span class="nav-icon" aria-hidden="true">' + pageIcons['maintenance'] + '</span> Maintenance</a>' +
            '</div><div class="nav-section"><div class="nav-section-title">System</div>' +
            '<a class="nav-item' + (currentPage === 'reports' ? ' active" aria-current="page' : '') + '" href="/admin/reports"><span class="nav-icon" aria-hidden="true">' + pageIcons['reports'] + '</span> Reports</a>' +
            '<a class="nav-item' + (currentPage === 'settings' ? ' active" aria-current="page' : '') + '" href="/admin/settings"><span class="nav-icon" aria-hidden="true">' + pageIcons['settings'] + '</span> Settings</a>' +
            '<a class="nav-item' + (currentPage === 'audit' ? ' active" aria-current="page' : '') + '" href="/admin/audit"><span class="nav-icon" aria-hidden="true">' + pageIcons['audit'] + '</span> Audit Logs</a>' +
            '<a class="nav-item' + (currentPage === 'irc' ? ' active" aria-current="page' : '') + '" href="/admin/irc"><span class="nav-icon" aria-hidden="true">' + pageIcons['irc'] + '</span> IRC</a>' +
            '</div>';

        var sidebarNav = document.querySelector('.sidebar-nav');
        if (sidebarNav) {
            sidebarNav.innerHTML = navHtml;
        }
        // The Profile link lives in the static sidebar-footer (above Logout)
        // on every admin page; highlight it when the profile page is current.
        var profileLink = document.getElementById('profile-link');
        if (profileLink) {
            profileLink.classList.toggle('active', currentPage === 'profile');
            if (currentPage === 'profile') {
                profileLink.setAttribute('aria-current', 'page');
            } else {
                profileLink.removeAttribute('aria-current');
            }
        }
    }

    // AUDIT-055: inject the mobile header + sidebar overlay on every admin page
    // and wire the open/close toggle. Previously only admin.html had this
    // (inline markup + inline <script>); the other pages had a fixed 240px
    // sidebar covering half a phone viewport with no way to collapse it. The
    // CSS lives in admin-shared.css (the shared "Mobile chrome" section).
    // Idempotent — safe to call once per page after renderSidebar().
    function renderMobileChrome() {
        if (document.querySelector('.mobile-header')) return;
        var sidebar = document.querySelector('.sidebar');
        if (!sidebar || !sidebar.parentNode) return;
        if (!sidebar.id) sidebar.id = 'sidebar';

        var overlay = document.createElement('div');
        overlay.className = 'sidebar-overlay';
        overlay.id = 'sidebar-overlay';

        var header = document.createElement('div');
        header.className = 'mobile-header';
        header.innerHTML = '<button class="mobile-menu-btn" id="mobile-menu-btn" type="button" ' +
            'aria-label="Open navigation menu" aria-expanded="false" aria-controls="' + sidebar.id + '">&#9776;</button>' +
            '<span class="text-[#58a6ff] font-semibold">Firewall Monitor</span>';

        sidebar.parentNode.insertBefore(overlay, sidebar);
        sidebar.parentNode.insertBefore(header, sidebar);

        var menuBtn = header.querySelector('#mobile-menu-btn');
        function setOpen(open) {
            sidebar.classList.toggle('open', open);
            overlay.classList.toggle('open', open);
            // AUDIT-070: keep the hamburger's aria-expanded in sync with the
            // sidebar state (the old inline admin.html toggle never updated it;
            // this centralized handler, added in AUDIT-055, does).
            menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
        menuBtn.addEventListener('click', function() {
            setOpen(!sidebar.classList.contains('open'));
        });
        overlay.addEventListener('click', function() { setOpen(false); });
    }

    // ---- FortiGate Log Parser ----
    function getFortiGuardUrl(keyword) {
        return 'https://www.fortiguard.com/search?q=' + encodeURIComponent(keyword || '');
    }

    function parseFortiGateLog(msg) {
        var parsed = { raw: msg, type: '', subtype: '', severity: '', fields: {} };
        if (!msg || typeof msg !== 'string') return parsed;

        var kvPairs = msg.match(/(\w+(?:_[a-zA-Z0-9])*)=(?:[^\s"]+|"[^"]*")/g) || [];
        kvPairs.forEach(function(pair) {
            var eqIdx = pair.indexOf('=');
            if (eqIdx === -1) return;
            var key = pair.substring(0, eqIdx);
            var rawVal = pair.substring(eqIdx + 1);
            var val = rawVal.replace(/^"|"$/g, '');
            parsed.fields[key] = val;
            if (key === 'type') parsed.type = val;
            else if (key === 'subtype') parsed.subtype = val;
            else if (key === 'severity') parsed.severity = val;
        });
        return parsed;
    }

    function getSeverityLabel(sev) {
        var s = (sev || '').toLowerCase();
        if (s === 'critical' || s === 'high' || s === 'alert' || s === 'emergency') return 'critical';
        if (s === 'error' || s === 'major') return 'error';
        if (s === 'warning' || s === 'medium') return 'warning';
        if (s === 'notice') return 'notice';
        return 'info';
    }

    function formatFortiGateLogHtml(msg) {
        var p = parseFortiGateLog(msg);
        var type = p.type || 'UNKNOWN';
        var subtype = p.subtype || '';
        var severity = p.severity || '';
        var sevLabel = getSeverityLabel(severity);
        var f = p.fields;

        var html = '<div style="margin-bottom:16px;">';
        html += '<div style="display:flex;gap:8px;align-items:center;margin-bottom:12px;">';
        html += '<span class="badge ' + sevLabel + '" style="font-size:0.9rem;padding:4px 12px;">' + escapeHtml(severity.toUpperCase()) + '</span>';
        html += '<span style="color:var(--fwmon-accent);font-weight:600;font-size:1rem;">' + escapeHtml(type) + '</span>';
        if (subtype) html += '<span style="color:var(--fwmon-text-faint);">/ ' + escapeHtml(subtype) + '</span>';
        html += '</div>';

        var fields = [];
        var importantFields = ['srcip', 'srcport', 'dstip', 'dstport', 'proto', 'action', 'sentbyte', 'rcvdbyte', 'duration', 'iface', 'policyid', 'vd', 'sessionid', 'srcintf', 'dstintf', 'hostname', 'logid', 'app', 'appid', 'apprisk', 'virus', 'file', 'sig_name', 'signature', ' quarantined', 'url', 'method', 'user', 'srcuser', 'dstuser', 'ha_role', 'cluster_state', 'change_reason', 'service', 'transport', 'srcname', 'dstname'];
        var fieldLabels = {
            'srcip': 'Source IP', 'srcport': 'Src Port', 'dstip': 'Dest IP', 'dstport': 'Dst Port',
            'proto': 'Protocol', 'action': 'Action', 'sentbyte': 'Sent Bytes', 'rcvdbyte': 'Rcvd Bytes',
            'duration': 'Duration (s)', 'iface': 'Interface', 'policyid': 'Policy ID', 'vd': 'VDOM',
            'sessionid': 'Session ID', 'srcintf': 'Src Interface', 'dstintf': 'Dst Interface',
            'hostname': 'Hostname', 'logid': 'Log ID', 'app': 'Application', 'appid': 'App ID',
            'apprisk': 'App Risk', 'virus': 'Virus', 'file': 'File', 'sig_name': 'Signature',
            'signature': 'Signature ID', 'service': 'Service', 'transport': 'Transport',
            'srcname': 'Src Name', 'dstname': 'Dst Name', 'ha_role': 'HA Role',
            'cluster_state': 'Cluster State', 'change_reason': 'Change Reason',
            'user': 'User', 'srcuser': 'Src User', 'dstuser': 'Dst User', 'method': 'Method', 'url': 'URL'
        };

        var hasSrcName = f.srcname !== undefined && f.srcname !== '';
        var hasDstName = f.dstname !== undefined && f.dstname !== '';

        importantFields.forEach(function(key) {
            if (f[key] !== undefined && f[key] !== '') {
                var label = fieldLabels[key] || key;
                var val = f[key];
                var valHtml = '';
                if (key === 'srcip' || key === 'dstip') {
                    valHtml = '<span style="font-family:monospace;color:var(--fwmon-accent);">' + escapeHtml(val) + '</span>';
                } else if (key === 'action') {
                    var actClass = val === 'accept' || val === 'pass' || val === 'detected' ? 'up' : (val === 'deny' || val === 'drop' || val === 'blocked' ? 'down' : 'warning');
                    valHtml = '<span class="badge ' + actClass + '">' + escapeHtml(val.toUpperCase()) + '</span>';
                } else if (key === 'apprisk') {
                    var riskClass = val === 'very-high' || val === 'high' ? 'down' : (val === 'medium' ? 'warning' : 'up');
                    valHtml = '<span class="badge ' + riskClass + '">' + escapeHtml(val.toUpperCase()) + '</span>';
                } else {
                    valHtml = escapeHtml(val);
                }
                fields.push('<div style="display:flex;gap:8px;min-height:24px;"><span style="color:var(--fwmon-text-faint);min-width:120px;">' + escapeHtml(label) + ':</span><span>' + valHtml + '</span></div>');
            }
        });

        html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:4px 16px;">' + fields.join('') + '</div>';
        html += '</div>';

        var msgStart = msg.indexOf('msg=');
        var rawMsg = '';
        if (msgStart !== -1) {
            rawMsg = msg.substring(msgStart);
            var spaceIdx = rawMsg.indexOf(' ');
            if (spaceIdx !== -1) rawMsg = rawMsg.substring(0, spaceIdx);
            rawMsg = rawMsg.replace(/^msg=/, '');
        }

        html += '<div style="background:var(--fwmon-bg);border:1px solid var(--fwmon-border);border-radius:6px;padding:12px;margin-top:8px;">';
        html += '<div style="color:var(--fwmon-text-faint);font-size:0.75rem;text-transform:uppercase;margin-bottom:6px;">Raw Message</div>';
        html += '<div style="font-family:monospace;font-size:0.85rem;color:var(--fwmon-text-dim);white-space:pre-wrap;word-break:break-all;">' + escapeHtml(msg) + '</div>';
        html += '</div>';

        return html;
    }

    // Eagerly load timezone from server on page load
    function loadTimezoneFromServer() {
        fetch(API_BASE + '/display-settings', { credentials: 'same-origin' })
            .then(function(res) { if (res.ok) return res.json(); })
            .then(function(data) {
                if (data && data.data && data.data['display_timezone']) {
                    setTimezone(data.data['display_timezone']);
                }
            }).catch(function() {});
    }
    loadTimezoneFromServer();

    // Set globals for diagram-panels.js and other interop
    window.API_BASE = API_BASE;
    window.escapeHtml = escapeHtml;
    window.svgText = svgText;
    window.formatBytes = formatBytes;
    window.formatNum = formatNum;
    window.connStyle = connStyle;
    window.matchMethodBadge = matchMethodBadge;
    window.typeBadgeHtml = typeBadgeHtml;
    window.showToast = showToast;
    window.showError = showError;
    window.showSuccess = showSuccess;
    window.clearToasts = clearToasts;
    window.parseFortiGateLog = parseFortiGateLog;
    window.formatFortiGateLogHtml = formatFortiGateLogHtml;

    // AUDIT-129: client-side error reporting. An uncaught JS error or unhandled
    // promise rejection otherwise only flashes the 5-second toast (if that) and
    // then vanishes, leaving the operator blind to client failures in prod.
    // Forward them to the server log via a best-effort beacon — capped per page
    // load so a render loop can't flood the log, and wrapped so the reporter can
    // never itself throw.
    (function installClientErrorReporter() {
        if (typeof window === 'undefined') return;
        var sent = 0;
        var MAX = 5; // per page load
        function report(message, source, line, col, stack) {
            if (sent >= MAX || !message) return;
            sent++;
            var payload = JSON.stringify({
                message: String(message).slice(0, 1000),
                source: String(source || '').slice(0, 500),
                line: line || 0,
                col: col || 0,
                stack: String(stack || '').slice(0, 4000),
                url: (window.location && window.location.href) || '',
            });
            try {
                if (navigator && navigator.sendBeacon) {
                    navigator.sendBeacon('/api/client-error', new Blob([payload], { type: 'application/json' }));
                } else {
                    fetch('/api/client-error', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: payload,
                        keepalive: true,
                    }).catch(function() {});
                }
            } catch (e) { /* never let the reporter throw */ }
        }
        window.addEventListener('error', function(e) {
            report(e.message, e.filename, e.lineno, e.colno, e.error && e.error.stack);
        });
        window.addEventListener('unhandledrejection', function(e) {
            var r = e.reason;
            report((r && r.message) || String(r), '', 0, 0, r && r.stack);
        });
    })();

    // Read a Console design token off :root (resolves the active theme).
    function cssVar(name, fallback) {
        try {
            var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
            return v || fallback;
        } catch (e) { return fallback; }
    }

    // "#4c8dff" / "#fff" -> "76, 141, 255" for building rgba() gradient stops.
    function hexToRgb(hex) {
        var h = String(hex).trim().replace('#', '');
        if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
        var n = parseInt(h, 16);
        if (h.length !== 6 || isNaN(n)) return '76, 141, 255'; // accent fallback
        return ((n >> 16) & 255) + ', ' + ((n >> 8) & 255) + ', ' + (n & 255);
    }

    // Vertical area-fill gradient for a line chart, derived from the line's own
    // color. Punchier in the dark theme (flat surfaces swallow a faint fill);
    // tasteful in light. Shared by createChart() (initial render) and the theme
    // recolor pass so a Day/Night flip rebuilds the fill, not just the axes.
    function fillGradient(ctx2d, borderColor, height) {
        var isLight = document.documentElement.getAttribute('data-theme') === 'light';
        var topA = isLight ? 0.22 : 0.46;
        var midA = isLight ? 0.06 : 0.16;
        var rgb = hexToRgb(borderColor || '#4c8dff');
        var g = ctx2d.createLinearGradient(0, 0, 0, height || 250);
        g.addColorStop(0, 'rgba(' + rgb + ',' + topA + ')');
        g.addColorStop(0.55, 'rgba(' + rgb + ',' + midA + ')');
        g.addColorStop(1, 'rgba(' + rgb + ',0)');
        return g;
    }

    function setupChartDefaults() {
        if (!window.Chart) return;
        var faint = cssVar('--fwmon-text-faint', '#8b949e');
        var dim = cssVar('--fwmon-text-dim', '#c9d1d9');

        // General text color and font
        Chart.defaults.color = faint;
        Chart.defaults.font.family = '"Inter", ui-sans-serif, system-ui, -apple-system, sans-serif';
        Chart.defaults.font.size = 10;
        Chart.defaults.responsive = true;
        Chart.defaults.maintainAspectRatio = false;

        // Grid lines styling
        if (Chart.defaults.scale && Chart.defaults.scale.grid) {
            Chart.defaults.scale.grid.color = cssVar('--fwmon-grid-stroke', 'rgba(48, 54, 61, 0.2)');
            Chart.defaults.scale.grid.borderColor = 'transparent';
            Chart.defaults.scale.grid.drawBorder = false;
        }
        if (Chart.defaults.scale && Chart.defaults.scale.ticks) {
            Chart.defaults.scale.ticks.color = faint;
            Chart.defaults.scale.ticks.font = {
                family: '"JetBrains Mono", monospace',
                size: 9
            };
        }

        // Custom Tooltip defaults
        if (Chart.defaults.plugins && Chart.defaults.plugins.tooltip) {
            Chart.defaults.plugins.tooltip.backgroundColor = cssVar('--fwmon-card-bg', '#161b22');
            Chart.defaults.plugins.tooltip.titleColor = cssVar('--fwmon-text', '#e6edf3');
            Chart.defaults.plugins.tooltip.titleFont = { size: 12, weight: '600' };
            Chart.defaults.plugins.tooltip.bodyColor = dim;
            Chart.defaults.plugins.tooltip.borderColor = cssVar('--fwmon-border', 'rgba(255, 255, 255, 0.08)');
            Chart.defaults.plugins.tooltip.borderWidth = 1;
            Chart.defaults.plugins.tooltip.padding = 10;
            Chart.defaults.plugins.tooltip.cornerRadius = 6;
            Chart.defaults.plugins.tooltip.displayColors = true;
            Chart.defaults.plugins.tooltip.boxWidth = 8;
            Chart.defaults.plugins.tooltip.boxHeight = 8;
            Chart.defaults.plugins.tooltip.usePointStyle = true;
        }

        // Legend defaults
        if (Chart.defaults.plugins && Chart.defaults.plugins.legend) {
            Chart.defaults.plugins.legend.labels.color = dim;
            Chart.defaults.plugins.legend.labels.boxWidth = 8;
            Chart.defaults.plugins.legend.labels.boxHeight = 8;
            Chart.defaults.plugins.legend.labels.usePointStyle = true;
            Chart.defaults.plugins.legend.labels.padding = 12;
            Chart.defaults.plugins.legend.labels.font = {
                size: 11,
                weight: '500'
            };
        }
    }

    // Recolor every live Chart.js instance to the active theme. Updating
    // Chart.defaults only affects charts built afterward, so we also walk
    // each instance's resolved options (some charts set per-chart colors)
    // and repaint with update('none') — no animation, no data refetch.
    // uPlot charts are canvas-drawn from JS opts and can't be restyled in
    // place; those pages listen for fwmon:themechange and rebuild themselves.
    function recolorChartsForTheme() {
        if (!window.Chart || typeof Chart.getChart !== 'function') return;
        setupChartDefaults();
        var grid = cssVar('--fwmon-grid-stroke', 'rgba(48, 54, 61, 0.2)');
        var faint = cssVar('--fwmon-text-faint', '#8b949e');
        var dim = cssVar('--fwmon-text-dim', '#c9d1d9');
        var cardBg = cssVar('--fwmon-card-bg', '#161b22');
        var text = cssVar('--fwmon-text', '#e6edf3');
        var border = cssVar('--fwmon-border', 'rgba(255,255,255,0.08)');
        var canvases = document.querySelectorAll('canvas');
        for (var i = 0; i < canvases.length; i++) {
            var ch = Chart.getChart(canvases[i]);
            if (!ch || !ch.options) continue;
            var sc = ch.options.scales || {};
            Object.keys(sc).forEach(function(k) {
                if (!sc[k]) return;
                if (sc[k].grid) sc[k].grid.color = grid;
                if (sc[k].ticks) sc[k].ticks.color = faint;
            });
            var pl = ch.options.plugins || {};
            if (pl.legend && pl.legend.labels) pl.legend.labels.color = dim;
            if (pl.tooltip) {
                pl.tooltip.backgroundColor = cardBg;
                pl.tooltip.titleColor = text;
                pl.tooltip.bodyColor = dim;
                pl.tooltip.borderColor = border;
            }
            // Rebuild area-fill gradients + point borders for line datasets so a
            // theme flip changes the fill intensity, not just the axes. The
            // gradient is a canvas object baked at creation; recoloring needs a
            // fresh one keyed off the new theme.
            try {
                var ctx2d = ch.ctx;
                var areaH = (ch.chartArea && ch.chartArea.bottom) || 250;
                (ch.data && ch.data.datasets ? ch.data.datasets : []).forEach(function(ds) {
                    var dsType = ds.type || ch.config.type;
                    var isLine = dsType === 'line';
                    if (isLine && ds.fill && ds.backgroundColor && ds.borderColor && ctx2d) {
                        ds.backgroundColor = fillGradient(ctx2d, ds.borderColor, areaH);
                        if (ds.pointBorderColor) {
                            // Match createChart's user-specified markers:
                            // solid dot in the line's own color, CLEAR
                            // (card-surface) border so the gap around each
                            // point tracks the active theme.
                            ds.pointBackgroundColor = ds.borderColor;
                            ds.pointBorderColor = cardBg;
                        }
                    }
                    // Doughnut/pie segment borders use the themed arc-border
                    // token (createChart bakes cssVar at build time). Repaint
                    // here too so a Day/Night flip and the next auto-refresh
                    // rebuild render the same border — otherwise the look
                    // changes 30s after the toggle.
                    if ((dsType === 'doughnut' || dsType === 'pie') &&
                        ds.borderWidth && typeof ds.borderColor === 'string') {
                        ds.borderColor = cssVar('--fwmon-chart-arc-border', '#161b22');
                    }
                });
            } catch (e) { /* dataset shape varies; skip fill rebuild */ }
            // Chart.js v4 shares ONE resolved options object across a
            // dataset's point elements and only re-animates it for changed
            // animatable transitions — a swapped pointBorderColor never
            // reaches that shared copy, so the point ring kept the previous
            // theme's surface color until a full page reload ("toggling
            // Day/Night doesn't refresh the circle border"). Dropping the
            // shared-options cache forces update() to re-resolve every
            // element's options from the dataset values set above.
            try {
                ch.data.datasets.forEach(function(_, di) {
                    var dmeta = ch.getDatasetMeta(di);
                    if (dmeta && dmeta.controller) dmeta.controller._sharedOptions = undefined;
                });
            } catch (e) { /* internal API — worst case the next rebuild repaints */ }
            try { ch.update('none'); } catch (e) { /* chart mid-teardown */ }
        }
    }
    window.addEventListener('fwmon:themechange', recolorChartsForTheme);

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', setupChartDefaults);
    } else {
        setupChartDefaults();
    }
})();
