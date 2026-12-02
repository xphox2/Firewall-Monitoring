import { describe, expect, it } from 'vitest';
import {
  commandTone,
  commandTypeLabel,
  isLiveCommand,
  liveCommandCount,
  type ProbeCommand,
} from './probe-commands';

function command(status: string): ProbeCommand {
  return { id: 1, command_id: 'c-1', probe_id: 5, type: 'noop', status };
}

describe('isLiveCommand', () => {
  it('is true only for the statuses the server still cancels', () => {
    expect(isLiveCommand(command('pending'))).toBe(true);
    expect(isLiveCommand(command('dispatched'))).toBe(true);
    expect(isLiveCommand(command('succeeded'))).toBe(false);
    expect(isLiveCommand(command('failed'))).toBe(false);
    expect(isLiveCommand(command('expired'))).toBe(false);
  });
});

describe('commandTone', () => {
  it('maps each status to its colour family', () => {
    expect(commandTone('succeeded')).toBe('ok');
    expect(commandTone('pending')).toBe('warn');
    expect(commandTone('dispatched')).toBe('warn');
    expect(commandTone('failed')).toBe('crit');
    expect(commandTone('expired')).toBe('mute');
    expect(commandTone('')).toBe('mute');
  });
});

describe('commandTypeLabel', () => {
  it('names the known types and passes an unknown one through', () => {
    expect(commandTypeLabel('noop')).toBe('Heartbeat test (noop)');
    expect(commandTypeLabel('apply_ipsec')).toBe('IPsec apply');
    expect(commandTypeLabel('future_type')).toBe('future_type');
    expect(commandTypeLabel('')).toBe('unknown');
  });
});

describe('liveCommandCount', () => {
  it('counts pending and dispatched commands and survives a null list', () => {
    expect(liveCommandCount(null)).toBe(0);
    expect(liveCommandCount(undefined)).toBe(0);
    expect(
      liveCommandCount([command('pending'), command('dispatched'), command('expired')]),
    ).toBe(2);
  });
});
