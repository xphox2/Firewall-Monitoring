import { describe, expect, it } from 'vitest';
import { ApiError } from './api';
import {
  DEFAULT_PROBE_PORT,
  probeTestBody,
  probeTestDraft,
  probeTestFailure,
  probeTestKey,
  probeTestProblem,
  probeTestResult,
} from './probe-test';

describe('probe test draft', () => {
  it('starts from the registered address and the default port', () => {
    expect(probeTestDraft({ listen_address: ' 203.0.113.5 ', listen_port: 9443 })).toEqual({
      address: '203.0.113.5',
      port: '9443',
    });
    expect(probeTestDraft(null)).toEqual({ address: '', port: String(DEFAULT_PROBE_PORT) });
  });

  it('refuses a missing address and a bad port before asking the server', () => {
    expect(probeTestProblem({ address: '', port: '8089' })).toMatch(/address/);
    expect(probeTestProblem({ address: '203.0.113.5', port: '70000' })).toMatch(/1 to 65535/);
    expect(probeTestProblem({ address: '203.0.113.5', port: 'x' })).toMatch(/port/);
    expect(probeTestProblem({ address: '203.0.113.5', port: '8089' })).toBeNull();
  });

  it('sends the address and the port as a number', () => {
    expect(probeTestBody({ address: ' collector.example.com ', port: '8089' })).toEqual({
      listen_address: 'collector.example.com',
      listen_port: 8089,
    });
  });
});

describe('probe test answers', () => {
  it('reads a reached and an unreached collector', () => {
    expect(probeTestResult({ success: true, online: true, message: 'Connected successfully' }).tone).toBe('ok');
    const down = probeTestResult({ success: false, online: false, message: 'Failed to connect to probe' });
    expect(down.tone).toBe('crit');
    expect(down.detail).toContain('Failed to connect to probe');
  });

  it('shows the server\'s refusal of a private address as it is, and says why', () => {
    const out = probeTestFailure(new ApiError('Invalid or disallowed listen address', 400));
    expect(out.title).toBe('Invalid or disallowed listen address');
    expect(out.detail).toMatch(/private/);
    expect(out.tone).toBe('warn');
  });

  it('reports any other failure as the test not running', () => {
    expect(probeTestFailure(new ApiError('Requires the operator role', 403)).title).toBe('The test could not run');
    expect(probeTestFailure(new Error('network down')).detail).toBe('network down');
  });
});

describe('probe test key', () => {
  const draft = { address: ' 203.0.113.5 ', port: '9443' };
  it('is the same for the same collector and the same address sent', () => {
    expect(probeTestKey(5, draft)).toBe(probeTestKey(5, { address: '203.0.113.5', port: '9443' }));
  });
  it('changes with the collector, the address or the port', () => {
    const key = probeTestKey(5, draft);
    expect(probeTestKey(6, draft)).not.toBe(key);
    expect(probeTestKey(5, { ...draft, address: '203.0.113.6' })).not.toBe(key);
    expect(probeTestKey(5, { ...draft, port: '8089' })).not.toBe(key);
    expect(probeTestKey(null, draft)).not.toBe(key);
  });
});
