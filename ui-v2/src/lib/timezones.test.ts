import { describe, expect, it } from 'vitest';
import { TIMEZONE_CHOICES, timezoneError, timezoneLabel, timezoneOptions } from './timezones';

describe('timezoneError', () => {
  it('accepts every offered zone', () => {
    for (const tz of TIMEZONE_CHOICES) expect(timezoneError(tz)).toBeNull();
  });

  it('refuses a blank, a typo and an over-long value', () => {
    expect(timezoneError('')).toBe('Choose a timezone.');
    expect(timezoneError(undefined)).toBe('Choose a timezone.');
    expect(timezoneError('Europe/Berlinn')).toContain('not a timezone');
    expect(timezoneError('x'.repeat(65))).toContain('64 characters');
  });
});

describe('timezoneLabel', () => {
  it('adds the abbreviation', () => {
    expect(timezoneLabel('UTC', new Date('2026-01-15T12:00:00Z'))).toBe('UTC (UTC)');
    expect(timezoneLabel('America/New_York', new Date('2026-01-15T12:00:00Z'))).toBe(
      'America/New York (EST)',
    );
    expect(timezoneLabel('America/New_York', new Date('2026-07-15T12:00:00Z'))).toBe(
      'America/New York (EDT)',
    );
  });

  it('falls back to the name for an unknown zone', () => {
    expect(timezoneLabel('Not/A_Zone')).toBe('Not/A Zone');
  });
});

describe('timezoneOptions', () => {
  it('lists the offered zones', () => {
    const options = timezoneOptions('UTC');
    expect(options).toHaveLength(TIMEZONE_CHOICES.length);
    expect(options.some((o) => o.value === 'America/New_York')).toBe(true);
  });

  it('keeps a stored zone that is not in the list', () => {
    const options = timezoneOptions('Europe/Vienna');
    expect(options[0]!.value).toBe('Europe/Vienna');
    expect(options).toHaveLength(TIMEZONE_CHOICES.length + 1);
  });

  it('labels a stored typo instead of hiding it', () => {
    expect(timezoneOptions('Europe/Berlinn')[0]).toEqual({
      value: 'Europe/Berlinn',
      label: 'Europe/Berlinn (not a known timezone)',
    });
  });
});
