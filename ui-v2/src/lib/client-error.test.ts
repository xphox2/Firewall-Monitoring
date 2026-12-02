import { describe, expect, it } from 'vitest';
import {
  CLIENT_ERROR_MAX_PER_LOAD,
  createClientErrorReporter,
  describeRejection,
  scrubClientErrorText,
  scrubPageUrl,
  type ClientErrorReport,
} from './client-error';

function harness(max?: number) {
  const sent: ClientErrorReport[] = [];
  const reporter = createClientErrorReporter({
    send: (r) => sent.push(r),
    url: () => 'https://fw.example.com/admin/v2/overview',
    max,
  });
  return { sent, reporter };
}

describe('client error reporter', () => {
  it('sends the fields the server binds', () => {
    const { sent, reporter } = harness();
    expect(
      reporter.report({ message: 'boom', source: 'app.js', line: 12, col: 7, stack: 'at x' }),
    ).toBe(true);
    expect(sent).toEqual([
      {
        message: 'boom',
        source: 'app.js',
        line: 12,
        col: 7,
        stack: 'at x',
        url: 'https://fw.example.com/admin/v2/overview',
      },
    ]);
  });

  it('caps the reports per page load', () => {
    const { sent, reporter } = harness();
    for (let i = 0; i < 20; i += 1) reporter.report({ message: `error ${i}` });
    expect(sent).toHaveLength(CLIENT_ERROR_MAX_PER_LOAD);
    expect(reporter.sent()).toBe(CLIENT_ERROR_MAX_PER_LOAD);
  });

  it('does not spend the cap on a repeat of the same error', () => {
    const { sent, reporter } = harness(2);
    expect(reporter.report({ message: 'same', line: 1 })).toBe(true);
    expect(reporter.report({ message: 'same', line: 1 })).toBe(false);
    expect(reporter.report({ message: 'other' })).toBe(true);
    expect(sent.map((r) => r.message)).toEqual(['same', 'other']);
  });

  it('drops an empty message and truncates long fields', () => {
    const { sent, reporter } = harness();
    expect(reporter.report({ message: '   ' })).toBe(false);
    expect(reporter.report({ message: undefined })).toBe(false);
    reporter.report({ message: 'm'.repeat(5000), stack: 's'.repeat(9000), line: 'x' });
    expect(sent[0]!.message).toHaveLength(1000);
    expect(sent[0]!.stack).toHaveLength(4000);
    expect(sent[0]!.line).toBe(0);
  });

  it('never throws when the transport does', () => {
    const reporter = createClientErrorReporter({
      send: () => {
        throw new Error('offline');
      },
      url: () => '',
    });
    expect(reporter.report({ message: 'boom' })).toBe(false);
  });
});

describe('describeRejection', () => {
  it('reads an Error', () => {
    const err = new Error('nope');
    expect(describeRejection(err).message).toBe('nope');
    expect(describeRejection(err).stack).toContain('nope');
  });

  it('stringifies anything else', () => {
    expect(describeRejection('plain')).toEqual({ message: 'plain', stack: '' });
    expect(describeRejection(undefined)).toEqual({ message: '', stack: '' });
    expect(describeRejection({ code: 1 }).message).toBe('[object Object]');
  });
});

describe('what leaves the browser', () => {
  it('cuts every URL at its path', () => {
    expect(scrubPageUrl('https://fw.example.com/admin/v2/alerts?alert=7#x')).toBe(
      'https://fw.example.com/admin/v2/alerts',
    );
    expect(
      scrubClientErrorText(
        'at load (https://fw.example.com/admin/static/v2/v2.js?v=3:10:5) GET /admin/api/x?token=abc failed',
      ),
    ).toBe('at load (https://fw.example.com/admin/static/v2/v2.js) GET /admin/api/x failed');
  });

  it('blanks a value written next to a credential name', () => {
    expect(scrubClientErrorText('bad body {"password":"hunter2","name":"a"}')).toBe(
      'bad body {"password":[redacted],"name":"a"}',
    );
    expect(scrubClientErrorText('registration_key=abc123 rejected')).toBe(
      'registration_key=[redacted] rejected',
    );
    expect(scrubClientErrorText('TypeError: x is undefined')).toBe('TypeError: x is undefined');
  });

  it('applies both to a report', () => {
    const sent: Array<Record<string, unknown>> = [];
    const reporter = createClientErrorReporter({
      send: (report) => sent.push({ ...report }),
      url: () => 'https://fw.example.com/admin/v2/flows?src=192.0.2.1',
    });
    reporter.report({
      message: 'failed: token=abc',
      source: 'https://fw.example.com/admin/static/v2/v2.js?v=1',
      stack: 'Error\n at https://fw.example.com/a.js?k=1:1:1',
    });
    expect(sent[0]).toMatchObject({
      message: 'failed: token=[redacted]',
      source: 'https://fw.example.com/admin/static/v2/v2.js',
      url: 'https://fw.example.com/admin/v2/flows',
    });
    expect(String(sent[0].stack)).not.toContain('k=1');
  });
});
