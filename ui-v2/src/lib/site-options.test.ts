import { describe, expect, it } from 'vitest';
import {
  SITE_COUNTRY_GROUPS,
  SITE_REGION_GROUPS,
  SITE_TIMEZONE_GROUPS,
  isKnownSiteChoice,
  unlistedSiteChoice,
  type SiteChoiceGroup,
} from './site-options';

function values(groups: SiteChoiceGroup[]): string[] {
  return groups.flatMap((group) => group.options.map((option) => option.value));
}

describe('the site choice lists', () => {
  it('store countries as ISO alpha-3 codes', () => {
    const codes = values(SITE_COUNTRY_GROUPS);
    expect(codes).toContain('USA');
    // OTHER is the list's catch-all entry.
    expect(codes.every((code) => code === 'OTHER' || /^[A-Z]{3}$/.test(code))).toBe(true);
  });

  it('offer IANA zone names', () => {
    const zones = values(SITE_TIMEZONE_GROUPS);
    expect(zones).toContain('UTC');
    expect(zones).toContain('America/New_York');
    // Every zone the list offers is one the runtime can format in.
    for (const zone of zones) {
      expect(() => new Intl.DateTimeFormat('en-US', { timeZone: zone })).not.toThrow();
    }
  });

  it('never offer the same value twice in one list', () => {
    for (const groups of [SITE_COUNTRY_GROUPS, SITE_REGION_GROUPS, SITE_TIMEZONE_GROUPS]) {
      const all = values(groups);
      expect(new Set(all).size).toBe(all.length);
    }
  });
});

describe('unlistedSiteChoice', () => {
  it('is null for a listed or an empty value', () => {
    expect(unlistedSiteChoice(SITE_COUNTRY_GROUPS, 'USA')).toBeNull();
    expect(unlistedSiteChoice(SITE_COUNTRY_GROUPS, '')).toBeNull();
    expect(unlistedSiteChoice(SITE_COUNTRY_GROUPS, null)).toBeNull();
    expect(isKnownSiteChoice(SITE_REGION_GROUPS, 'US-East')).toBe(true);
  });

  it('keeps a stored value the list does not hold', () => {
    expect(unlistedSiteChoice(SITE_COUNTRY_GROUPS, 'US')).toEqual({
      value: 'US',
      label: 'US (current value)',
    });
    expect(unlistedSiteChoice(SITE_REGION_GROUPS, 'us-east')?.value).toBe('us-east');
  });
});
