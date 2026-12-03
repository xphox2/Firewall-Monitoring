/**
 * The executive report preview on the System → Email Reports tab.
 *
 * The classic console built the report inline on the page and rebuilt it on
 * every period / theme / layout change, cancellably (admin-reports.js). The
 * pure parts of that live here so they can be tested without a DOM.
 */

export type ReportPeriod = 'daily' | 'weekly';
export type ReportTheme = 'dark' | 'light';
export type ReportLayout = 'web' | 'email';

/** What one preview build is for. */
export interface ReportChoice {
  period: ReportPeriod;
  theme: ReportTheme;
  layout: ReportLayout;
}

/** Changes are applied after this pause, so stepping through choices builds once. */
export const REPORT_PREVIEW_DEBOUNCE_MS = 400;

/** `GET /admin/api/reports/preview` for a choice (PreviewReport reads all three). */
export function reportPreviewPath(choice: ReportChoice): string {
  const params = new URLSearchParams({
    period: choice.period,
    theme: choice.theme,
    layout: choice.layout,
  });
  return `/admin/api/reports/preview?${params.toString()}`;
}

export function sameReportChoice(a: ReportChoice, b: ReportChoice): boolean {
  return a.period === b.period && a.theme === b.theme && a.layout === b.layout;
}

/**
 * The height for the preview frame: the report's own height plus a little
 * room, never below the floor (an empty or still-loading document measures 0).
 */
export function reportFrameHeight(contentHeight: number, floor = 320): number {
  if (!Number.isFinite(contentHeight) || contentHeight <= 0) return floor;
  return Math.max(floor, Math.ceil(contentHeight) + 24);
}

/** The export file name, after the period of the report ON SCREEN. */
export function reportExportName(period: ReportPeriod, now: Date): string {
  return `fwmon-report-${period}-${now.toISOString().slice(0, 10)}.html`;
}
