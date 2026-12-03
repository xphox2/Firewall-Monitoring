import { describe, expect, it } from 'vitest';
import {
  reportExportName,
  reportFrameHeight,
  reportPreviewPath,
  sameReportChoice,
} from './report-preview';

describe('report preview', () => {
  it('asks for the period, theme and layout the controls name', () => {
    expect(reportPreviewPath({ period: 'weekly', theme: 'light', layout: 'email' })).toBe(
      '/admin/api/reports/preview?period=weekly&theme=light&layout=email',
    );
  });

  it('compares choices field by field', () => {
    const a = { period: 'daily', theme: 'dark', layout: 'web' } as const;
    expect(sameReportChoice(a, { ...a })).toBe(true);
    expect(sameReportChoice(a, { ...a, theme: 'light' })).toBe(false);
    expect(sameReportChoice(a, { ...a, period: 'weekly' })).toBe(false);
    expect(sameReportChoice(a, { ...a, layout: 'email' })).toBe(false);
  });

  it('sizes the frame to the report, with a floor', () => {
    expect(reportFrameHeight(2000)).toBe(2024);
    expect(reportFrameHeight(100)).toBe(320);
    expect(reportFrameHeight(0)).toBe(320);
    expect(reportFrameHeight(Number.NaN)).toBe(320);
    expect(reportFrameHeight(1000.4, 200)).toBe(1025);
  });

  it('names the export after the period on screen', () => {
    expect(reportExportName('weekly', new Date('2026-03-01T10:00:00Z'))).toBe(
      'fwmon-report-weekly-2026-03-01.html',
    );
  });
});
