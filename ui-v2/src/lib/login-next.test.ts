import { describe, expect, it } from 'vitest';
import { loginUrlFor, safeNext } from './login-next';

const ORIGIN = 'https://fwmon.example.com';

describe('safeNext', () => {
  it('follows a console page, keeping its query and hash', () => {
    expect(safeNext('/admin/v2', ORIGIN)).toBe('/admin/v2');
    expect(safeNext('/admin/v2/', ORIGIN)).toBe('/admin/v2/');
    expect(safeNext('/admin/v2/devices/7', ORIGIN)).toBe('/admin/v2/devices/7');
    expect(safeNext('/admin/v2/x?a=1&b=2', ORIGIN)).toBe('/admin/v2/x?a=1&b=2');
    expect(safeNext('/admin/v2/alerts?alert=5#top', ORIGIN)).toBe('/admin/v2/alerts?alert=5#top');
    // The same origin spelled out is still this console.
    expect(safeNext(`${ORIGIN}/admin/v2/overview`, ORIGIN)).toBe('/admin/v2/overview');
  });

  it('falls back to the console for no value', () => {
    expect(safeNext(null, ORIGIN)).toBe('/admin/v2');
    expect(safeNext(undefined, ORIGIN)).toBe('/admin/v2');
    expect(safeNext('', ORIGIN)).toBe('/admin/v2');
  });

  it.each([
    ['protocol-relative', '//evil.example'],
    ['protocol-relative to a console path', '//evil.example/admin/v2'],
    ['backslash host', '/\\evil.example'],
    ['backslash host to a console path', '/\\evil.example/admin/v2'],
    ['javascript URL', 'javascript:alert(1)'],
    ['data URL', 'data:text/html,<script>alert(1)</script>'],
    ['another origin', 'https://other.example/admin/v2'],
    ['another scheme of this host', 'http://fwmon.example.com/admin/v2'],
    ['encoded slashes', '%2F%2Fevil'],
    ['encoded slashes before the console path', '%2F%2Fevil.example/admin/v2'],
    ['lookalike prefix', '/admin/v2evil'],
    ['dot segments out of the console', '/admin/v2/../login'],
    ['encoded dot segments out of the console', '/admin/v2/%2e%2e/login'],
    ['the bare /admin path', '/admin'],
    ['an old /admin page path', '/admin/devices'],
    ['the sign-in page itself', '/admin/login'],
    ['the public dashboard', '/'],
  ])('refuses %s', (_label, raw) => {
    expect(safeNext(raw, ORIGIN)).toBe('/admin/v2');
  });
});

describe('loginUrlFor', () => {
  it('carries a console page as one encoded next parameter', () => {
    const url = loginUrlFor({ pathname: '/admin/v2/x', search: '?a=1&b=2', hash: '#h' });
    expect(url.startsWith('/admin/login?next=')).toBe(true);
    const next = new URL(url, ORIGIN).searchParams;
    expect([...next.keys()]).toEqual(['next']);
    expect(next.get('next')).toBe('/admin/v2/x?a=1&b=2#h');
    // What the sign-in page then follows is the same page.
    expect(safeNext(next.get('next'), ORIGIN)).toBe('/admin/v2/x?a=1&b=2#h');
  });

  it('sends any other page to the bare sign-in URL', () => {
    expect(loginUrlFor({ pathname: '/admin/devices', search: '?a=1', hash: '' })).toBe('/admin/login');
    expect(loginUrlFor({ pathname: '/static/v2/overview', search: '', hash: '' })).toBe('/admin/login');
    expect(loginUrlFor({ pathname: '/admin/v2evil', search: '', hash: '' })).toBe('/admin/login');
  });
});
