import { expect, test } from '@playwright/test';
import { dataRow } from './helpers';
import {
  FLOW_DETECTIONS_FIXTURE,
  FLOW_SAMPLES_FIXTURE,
  FLOW_STATS_FIXTURE,
  createDeferred,
  ensureFilterRowVisible,
  installStrictFlowsMocks,
  makePageOfSamples,
  sseFail,
  sseResult,
} from './flows-fixtures';
import type { RawResponse } from './mocks';

test.describe('v2 Flows parity', () => {
  test('shows conversations by default, renders flags/ASN chips and partial badges, and drills into samples', async ({
    page,
  }) => {
    let plainStatsCalls = 0;
    const streamQueries: string[] = [];

    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows/stats/stream',
        raw: (req) => {
          streamQueries.push(new URL(req.url()).search);
          return sseResult(FLOW_STATS_FIXTURE);
        },
      },
      {
        match: (u) => u.pathname === '/admin/api/flows/stats',
        onRequest: () => {
          plainStatsCalls += 1;
          return FLOW_STATS_FIXTURE;
        },
      },
    ]);

    await page.goto('/admin/v2/flows');
    await expect(page.getByRole('tab', { name: 'Top Conversations' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await expect(dataRow(page, '198.51.100.25')).toBeVisible();
    // Detections card is hidden when the unacknowledged list is empty.
    await expect(page.getByTestId('flows-detections-card')).toHaveCount(0);
    // Plain /flows/stats is never called when the SSE stream succeeds.
    expect(plainStatsCalls).toBe(0);
    expect(streamQueries[0]).toContain('hours=24');

    // Geo lookup renders .fwmon-flag and AS15169 chip.
    await expect(page.locator('.fwmon-flag').first()).toBeVisible();
    await expect(page.locator('.fwmon-asn', { hasText: 'AS15169' }).first()).toBeVisible();

    // Partial badges render on Protocols and Bandwidth Over Time.
    await expect(page.getByText('partial — reclassifying')).toBeVisible();
    await expect(page.getByText('partial — last hour only')).toBeVisible();

    // Desktop geometry: header is one row and filter row at most two lines at 1440.
    const width = page.viewportSize()?.width ?? 0;
    if (width >= 1440) {
      const headerRows = await page.getByTestId('flows-header').evaluate((el) => {
        const tops = new Set(
          Array.from(el.children).map((c) => Math.round(c.getBoundingClientRect().top / 8)),
        );
        return tops.size;
      });
      expect(headerRows).toBe(1);

      const filterLines = await page.getByTestId('flows-filter-row').evaluate((el) => {
        const tops = new Set(
          Array.from(el.children).map((c) => Math.round(c.getBoundingClientRect().top / 12)),
        );
        return tops.size;
      });
      expect(filterLines).toBeLessThanOrEqual(2);
    }

    // Conversation row click sets src + dst + dport and opens Flow Samples.
    await dataRow(page, '198.51.100.25').click();
    await expect(page.getByRole('tab', { name: 'Flow Samples' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(page.url()).toContain('src=10.0.0.5');
    expect(page.url()).toContain('dst=198.51.100.25');
    expect(page.url()).toContain('dport=443');
    expect(page.url()).toContain('tab=samples');

    // Reload restores URL state, chips, and active tab.
    await page.reload();
    await expect(page.getByRole('tab', { name: 'Flow Samples' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await expect(page.getByTestId('flows-active-chips')).toContainText('10.0.0.5');

    // Arrow keys switch data-card tabs while preserving all filter params.
    const samplesTab = page.getByRole('tab', { name: 'Flow Samples' });
    await samplesTab.focus();
    await page.keyboard.press('ArrowLeft');
    await expect(page.getByRole('tab', { name: 'Top Conversations' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(page.url()).toContain('src=10.0.0.5');
    expect(page.url()).toContain('dport=443');
  });

  test('toggles ranking rows on/off (sending unfiltered stats on second click), clears via chip x, and handles old deep links', async ({
    page,
  }) => {
    const streamQueries: string[] = [];
    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows/stats/stream',
        raw: (req) => {
          streamQueries.push(new URL(req.url()).search);
          return sseResult(FLOW_STATS_FIXTURE);
        },
      },
    ]);

    // An old NOC deep link with an empty dst=
    await page.goto('/admin/v2/flows?hours=6&tab=samples&src=10.0.0.5&dst=');
    await expect(page.getByRole('button', { name: '6h' })).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByRole('tab', { name: 'Flow Samples' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await expect(page.getByTestId('flows-active-chips')).toContainText('10.0.0.5');

    // Chip x clears src.
    await page.getByRole('button', { name: 'Clear src filter' }).click();
    await expect(page.getByTestId('flows-active-chips')).toHaveCount(0);

    // Click Top Sources row 192.0.2.10 -> chip + URL + src_addr sent.
    const countBeforeClick = streamQueries.length;
    const srcButton = page.getByRole('button', { name: /192\.0\.2\.10/ }).first();
    await srcButton.click();
    await expect(srcButton).toHaveAttribute('aria-pressed', 'true');
    expect(page.url()).toContain('src=192.0.2.10');
    await expect.poll(() => streamQueries.at(-1) ?? '').toContain('src_addr=192.0.2.10');

    // Second click on active row clears filter AND sends a new stats request for unfiltered view.
    const countAfterFirst = streamQueries.length;
    expect(countAfterFirst).toBeGreaterThan(countBeforeClick);
    await srcButton.click();
    await expect(srcButton).toHaveAttribute('aria-pressed', 'false');
    await expect.poll(() => streamQueries.length).toBeGreaterThan(countAfterFirst);
    expect(streamQueries.at(-1)).not.toContain('src_addr=');
  });

  test('preserves typing across 400ms debounce, merges cross-key clicks, lets same-key row win, honours Clear within 400ms, retains invalid partials with hint, and sends dst_port=0', async ({
    page,
  }) => {
    const streamQueries: string[] = [];
    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows/stats/stream',
        raw: (req) => {
          streamQueries.push(new URL(req.url()).search);
          return sseResult(FLOW_STATS_FIXTURE);
        },
      },
    ]);
    await page.goto('/admin/v2/flows');
    await ensureFilterRowVisible(page);

    const srcInput = page.getByLabel('Filter by source address');

    // 1. Type in Src then click a Top Countries row within 400ms -> both filters survive.
    await srcInput.fill('10.0.0.5');
    await page.getByRole('button', { name: /\bUS\b.*United States/ }).click();
    await expect.poll(() => page.url()).toContain('country=US');
    await expect.poll(() => page.url()).toContain('src=10.0.0.5');

    // 2. Type in Src then click a Top Sources row within 400ms -> Top Sources wins over draft.
    await ensureFilterRowVisible(page);
    await srcInput.fill('10.0.0.99');
    await page.getByRole('button', { name: /192\.0\.2\.10/ }).first().click();
    await expect.poll(() => page.url()).toContain('src=192.0.2.10');
    await expect(srcInput).toHaveValue('192.0.2.10');
    await page.waitForTimeout(450);
    expect(page.url()).toContain('src=192.0.2.10');

    // 3. Type in Src then Clear within 400ms -> filter does not come back.
    await srcInput.fill('10.0.0.77');
    await page.getByTestId('flows-filter-row').getByRole('button', { name: 'Clear' }).click();
    await expect(srcInput).toHaveValue('');
    await page.waitForTimeout(500);
    expect(page.url()).not.toContain('10.0.0.77');

    // 4. Type, pause > 400ms, keep typing -> no characters lost.
    await srcInput.pressSequentially('10.0.');
    await page.waitForTimeout(460);
    await srcInput.pressSequentially('0.9');
    await expect(srcInput).toHaveValue('10.0.0.9');
    await expect.poll(() => page.url()).toContain('src=10.0.0.9');
    await expect(page.getByTestId('flows-active-chips')).toContainText('10.0.0.9');

    // 5. Edit valid Src into an invalid partial and pause > 400ms -> text stays, hint shows, chip is gone.
    await srcInput.fill('10.0.0.');
    await page.waitForTimeout(460);
    await expect(srcInput).toHaveValue('10.0.0.');
    await expect(page.getByText(/Ignored by the server:.*source must be an IP or CIDR/)).toBeVisible();
    await expect(page.getByTestId('flows-active-chips')).toHaveCount(0);

    // 6. Invalid partial in Dst port (syncedValue '') is cleared when drilling into a port-0 conversation.
    const dportInput = page.getByLabel('Filter by destination port');
    await dportInput.fill('99999');
    await page.waitForTimeout(460);
    await expect(dportInput).toHaveValue('99999');
    await expect(page.getByText(/Ignored by the server:.*dst port must be 0–65535/)).toBeVisible();

    await dataRow(page, '203.0.113.42').click();
    await expect(page.getByRole('tab', { name: 'Flow Samples' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(page.url()).toContain('src=192.0.2.10');
    expect(page.url()).toContain('dst=203.0.113.42');
    expect(page.url()).not.toContain('dport=');
    await expect(dportInput).toHaveValue('');
    await expect(page.getByText(/dst port must be 0–65535/)).toHaveCount(0);

    // 7. Typing 0 into Dst port is accepted, renders a dport:0 chip, and sends dst_port=0.
    await ensureFilterRowVisible(page);
    await dportInput.fill('0');
    await dportInput.press('Enter');
    await expect.poll(() => page.url()).toContain('dport=0');
    await expect(page.getByTestId('flows-active-chips')).toContainText('dport:');
    await expect(page.getByTestId('flows-active-chips')).toContainText('0');
    await expect.poll(() => streamQueries.at(-1) ?? '').toContain('dst_port=0');
  });

  test('samples Load more, tab round-trips without re-sending on ready/cancelled/error, and Refresh recovery', async ({
    page,
  }) => {
    const sampleQueries: string[] = [];
    let mode: 'pages' | 'hold' | 'fail' = 'pages';
    let heldSample = createDeferred<RawResponse>();

    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows',
        raw: async (req) => {
          const url = new URL(req.url());
          sampleQueries.push(url.search);
          if (mode === 'hold') {
            return heldSample.promise;
          }
          if (mode === 'fail') {
            return {
              status: 500,
              contentType: 'application/json',
              body: JSON.stringify({ success: false, error: 'samples query timed out' }),
            };
          }
          const offset = Number(url.searchParams.get('offset') || '0');
          const rows = offset === 0 ? makePageOfSamples(1, 100) : makePageOfSamples(101, 25);
          return {
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ success: true, data: rows }),
          };
        },
      },
    ]);

    await page.goto('/admin/v2/flows?tab=samples');
    await expect(page.getByText('100 loaded (recent samples only)')).toBeVisible();
    expect(sampleQueries).toHaveLength(1);

    // Load more sends offset=100; switching Conversations -> Samples sends NO new request.
    await page.getByRole('button', { name: 'Load more' }).click();
    await expect(page.getByText('125 loaded (recent samples only)')).toBeVisible();
    expect(sampleQueries.at(-1)).toContain('offset=100');
    const afterLoadMore = sampleQueries.length;

    await page.getByRole('tab', { name: 'Top Conversations' }).click();
    await page.getByRole('tab', { name: 'Flow Samples' }).click();
    expect(sampleQueries).toHaveLength(afterLoadMore);

    // Cancelled samples load on new filter -> Conversations -> Samples sends no new request and keeps notice.
    mode = 'hold';
    heldSample = createDeferred<RawResponse>();
    await page.getByRole('button', { name: '6h' }).click();
    await expect(page.getByTestId('flows-samples-loading')).toBeVisible();
    await page.getByTestId('flows-samples-loading').getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByTestId('flows-samples-cancelled')).toContainText('Cancelled');
    const afterCancel = sampleQueries.length;

    await page.getByRole('tab', { name: 'Top Conversations' }).click();
    await page.getByRole('tab', { name: 'Flow Samples' }).click();
    expect(sampleQueries).toHaveLength(afterCancel);
    await expect(page.getByTestId('flows-samples-cancelled')).toBeVisible();
    await expect(
      page.getByTestId('flows-samples-cancelled').getByRole('button', { name: 'Retry' }),
    ).toBeVisible();

    // Refresh recovers from cancelled samples state, and a subsequent Load more failure recovers on Refresh too.
    mode = 'pages';
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect.poll(() => sampleQueries.length).toBeGreaterThan(afterCancel);
    await expect(page.getByTestId('flows-samples-cancelled')).toHaveCount(0);
    await expect(page.getByText('100 loaded (recent samples only)')).toBeVisible();

    mode = 'fail';
    await page.getByRole('button', { name: 'Load more' }).click();
    await expect(page.getByTestId('flows-samples-error')).toContainText('Could not load');
    await expect(page.getByText('100 loaded (recent samples only)')).toBeVisible();
    const afterLoadMoreFail = sampleQueries.length;

    mode = 'pages';
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect.poll(() => sampleQueries.length).toBeGreaterThan(afterLoadMoreFail);
    await expect(page.getByTestId('flows-samples-error')).toHaveCount(0);
  });

  test('samples failure keeps notice across tab switch and reloads on Refresh; exports 10,000 CSV with -recent- filename', async ({
    page,
  }) => {
    const sampleQueries: string[] = [];
    let shouldFailSamples = true;

    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows',
        raw: (req) => {
          const url = new URL(req.url());
          sampleQueries.push(url.search);
          if (url.searchParams.get('limit') === '10000') {
            return {
              status: 200,
              contentType: 'application/json',
              body: JSON.stringify({ success: true, data: FLOW_SAMPLES_FIXTURE }),
            };
          }
          if (shouldFailSamples) {
            return {
              status: 500,
              contentType: 'application/json',
              body: JSON.stringify({ success: false, error: 'database unavailable' }),
            };
          }
          return {
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify({ success: true, data: FLOW_SAMPLES_FIXTURE }),
          };
        },
      },
    ]);

    await page.goto('/admin/v2/flows?tab=samples&src=10.0.0.5');
    await expect(page.getByTestId('flows-samples-error')).toContainText('Could not load');
    const failedCount = sampleQueries.length;

    // Conversations -> Samples sends NO new request and keeps notice + Retry.
    await page.getByRole('tab', { name: 'Top Conversations' }).click();
    await page.getByRole('tab', { name: 'Flow Samples' }).click();
    expect(sampleQueries).toHaveLength(failedCount);
    await expect(page.getByTestId('flows-samples-error')).toBeVisible();

    // Refresh sends a new request and recovers.
    shouldFailSamples = false;
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect.poll(() => sampleQueries.length).toBeGreaterThan(failedCount);
    await expect(page.getByText('2 loaded (recent samples only)')).toBeVisible();

    // Export CSV asks for limit=10000 and names file with -recent-.
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export CSV' }).click();
    const download = await downloadPromise;
    expect(sampleQueries.at(-1)).toContain('limit=10000');
    expect(download.suggestedFilename()).toMatch(
      /^flows-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-recent-src-10\.0\.0\.5\.csv$/,
    );
  });

  test('handles stream fallback, fail+Retry, Cancel/Esc keeping previous figures, Refresh clearing cancelled notice, no stale figures after error, and Esc sparing first detections load', async ({
    page,
  }) => {
    let streamMode: 'fallback' | 'ok' | 'fail' | 'hold' = 'fallback';
    let streamCalls = 0;
    let heldStream = createDeferred<RawResponse>();
    let heldDetections = createDeferred<unknown>();
    let holdDetections = true;
    const detectionUrls: string[] = [];
    const drawerSampleUrls: string[] = [];

    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows/stats/stream',
        raw: async () => {
          streamCalls += 1;
          if (streamMode === 'fallback') {
            return { status: 502, contentType: 'text/plain', body: 'bad gateway' };
          }
          if (streamMode === 'fail') {
            return sseFail('Another long Flows report is running — try again in a minute.');
          }
          if (streamMode === 'hold') {
            return heldStream.promise;
          }
          return sseResult(FLOW_STATS_FIXTURE);
        },
      },
      {
        match: (u) => u.pathname === '/admin/api/flows/detections',
        onRequest: async (req) => {
          detectionUrls.push(new URL(req.url()).search);
          if (holdDetections) {
            return heldDetections.promise;
          }
          return FLOW_DETECTIONS_FIXTURE;
        },
      },
      {
        match: (u) => u.pathname === '/admin/api/flows',
        onRequest: (req) => {
          drawerSampleUrls.push(new URL(req.url()).search);
          return FLOW_SAMPLES_FIXTURE;
        },
      },
    ]);

    // 1. Esc during first load: hold stats AND detections; press Escape; stats cancels, detections is NOT aborted and card appears!
    streamMode = 'hold';
    heldStream = createDeferred<RawResponse>();
    heldDetections = createDeferred<unknown>();
    holdDetections = true;

    await page.goto('/admin/v2/flows');
    await expect(page.getByTestId('long-op-status')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('flows-stats-cancelled')).toContainText('Cancelled');
    // Resolve first detections load -> card appears with unacked=true and hours=24!
    holdDetections = false;
    heldDetections.resolve(FLOW_DETECTIONS_FIXTURE);
    await expect(page.getByTestId('flows-detections-card')).toBeVisible();
    expect(detectionUrls[0]).toContain('unacked=true');
    expect(detectionUrls[0]).toContain('hours=24');

    // Open detection drawer via Show button -> sampled-flows request includes protocol=6.
    await page.getByTestId('flows-detections-card').getByRole('button', { name: 'Show' }).click();
    await expect(page.getByRole('dialog')).toContainText('Detection Details');
    await expect(page.getByRole('button', { name: 'Acknowledge & dismiss' })).toBeVisible();
    await expect.poll(() => drawerSampleUrls.at(-1) ?? '').toContain('protocol=6');
    expect(drawerSampleUrls.at(-1)).toContain('src_addr=192.0.2.10');
    expect(drawerSampleUrls.at(-1)).toContain('dst_addr=10.0.0.5');
    expect(drawerSampleUrls.at(-1)).toContain('dst_port=445');
    await page.getByRole('button', { name: 'Close drawer' }).click();

    // 2. Fallback to plain /flows/stats on stream transport error before first event.
    streamMode = 'fallback';
    await page.getByTestId('flows-stats-cancelled').getByRole('button', { name: 'Retry' }).click();
    await expect(page.getByText('14,250')).toBeVisible();

    // 3a. Slow filter change -> Cancel button keeps previous figures (NOT '--'), then Refresh clears cancelled notice.
    streamMode = 'hold';
    heldStream = createDeferred<RawResponse>();
    await page.getByRole('button', { name: '6h' }).click();
    await expect(page.getByTestId('long-op-status')).toBeVisible();
    await page.getByTestId('long-op-status').getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByTestId('flows-stats-cancelled')).toContainText(
      'Cancelled — showing the previous figures',
    );
    await expect(page.getByText('14,250')).toBeVisible();

    // Refresh clears the cancelled notice and loads fresh figures.
    const callsBeforeRefresh = streamCalls;
    streamMode = 'ok';
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect.poll(() => streamCalls).toBeGreaterThan(callsBeforeRefresh);
    await expect(page.getByTestId('flows-stats-cancelled')).toHaveCount(0);
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(page.getByText('14,250')).toBeVisible();

    // 3b. Escape during a reload with previous figures also keeps previous figures (never '--').
    streamMode = 'hold';
    heldStream = createDeferred<RawResponse>();
    await page.getByRole('button', { name: '1h' }).click();
    await expect(page.getByTestId('long-op-status')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByTestId('flows-stats-cancelled')).toContainText(
      'Cancelled — showing the previous figures',
    );
    await expect(page.getByText('14,250')).toBeVisible();

    const callsBeforeEscRetry = streamCalls;
    streamMode = 'ok';
    await page.getByTestId('flows-stats-cancelled').getByRole('button', { name: 'Retry' }).click();
    await expect.poll(() => streamCalls).toBeGreaterThan(callsBeforeEscRetry);
    await expect(page.getByTestId('flows-stats-cancelled')).toHaveCount(0);
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(page.getByText('14,250')).toBeVisible();

    // 4a. SSE `fail` event shows error + Retry; clicking Retry sends a new request and recovers figures.
    const callsBeforeFail = streamCalls;
    streamMode = 'fail';
    await page.getByRole('button', { name: '12h' }).click();
    await expect.poll(() => streamCalls).toBeGreaterThan(callsBeforeFail);
    await expect(page.getByTestId('flows-stats-error')).toContainText(
      'Another long Flows report is running',
    );
    await expect(page.getByText('14,250')).toHaveCount(0);

    const callsBeforeFailRetry = streamCalls;
    streamMode = 'ok';
    await page.getByTestId('flows-stats-error').getByRole('button', { name: 'Retry' }).click();
    await expect.poll(() => streamCalls).toBeGreaterThan(callsBeforeFailRetry);
    await expect(page.getByTestId('flows-stats-error')).toHaveCount(0);
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(page.getByText('14,250')).toBeVisible();

    // 4b. ok -> failed -> new filter shows NO stale figures from two filters ago.
    streamMode = 'fail';
    await page.getByRole('button', { name: '30d' }).click();
    await expect(page.getByTestId('flows-stats-error')).toContainText(
      'Another long Flows report is running',
    );
    await expect(page.getByText('14,250')).toHaveCount(0);

    // Switch to a third filter held open: placeholder figures are suppressed ('--'), never '14,250'!
    streamMode = 'hold';
    heldStream = createDeferred<RawResponse>();
    await page.getByRole('button', { name: '7d' }).click();
    await expect(page.getByText('14,250')).toHaveCount(0);

    // Resolve and check bandwidth toggle + chart hover readout.
    heldStream.resolve(sseResult(FLOW_STATS_FIXTURE));
    await expect(page.getByText('14,250')).toBeVisible();

    await page.getByRole('button', { name: 'Combined' }).click();
    await expect(page.getByRole('button', { name: 'Combined' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    const over = page.locator('.u-over').first();
    await expect(over).toBeVisible();
    // Combined has 1 line series + 1 bar series: only the line series mounts a `.u-cursor-pt` hover dot.
    await expect(over.locator('.u-cursor-pt')).toHaveCount(1);
    await over.hover();
    await expect(page.getByTestId('chart-hover-readout')).toBeVisible();
    const ptTransform = await over
      .locator('.u-cursor-pt')
      .evaluate((el) => (el as HTMLElement).style.transform);
    expect(ptTransform).not.toContain('-10px');

    // Transfer mode (bars only) mounts zero `.u-cursor-pt` hover dots.
    await page.getByRole('button', { name: 'Transfer' }).click();
    await expect(page.locator('.u-over .u-cursor-pt')).toHaveCount(0);
  });
});
