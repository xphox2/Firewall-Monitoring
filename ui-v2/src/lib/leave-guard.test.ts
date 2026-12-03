import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_LEAVE_GUARD_MESSAGE,
  blocksHistoryNavigation,
  isLeaveGuardActive,
  leaveGuardMessage,
  registerLeaveGuard,
  subscribeLeaveGuard,
} from './leave-guard';

describe('leave guard registry', () => {
  it('is inactive until a guard is registered, and again once it is released', () => {
    expect(isLeaveGuardActive()).toBe(false);
    expect(leaveGuardMessage()).toBeNull();
    const release = registerLeaveGuard('Save the codes first.');
    expect(isLeaveGuardActive()).toBe(true);
    expect(leaveGuardMessage()).toBe('Save the codes first.');
    release();
    expect(isLeaveGuardActive()).toBe(false);
    expect(leaveGuardMessage()).toBeNull();
  });

  it('falls back to the default message', () => {
    const release = registerLeaveGuard();
    expect(leaveGuardMessage()).toBe(DEFAULT_LEAVE_GUARD_MESSAGE);
    release();
  });

  it('stays active until every guard is released, and a double release is harmless', () => {
    const a = registerLeaveGuard('a');
    const b = registerLeaveGuard('b');
    expect(leaveGuardMessage()).toBe('b');
    b();
    b();
    expect(isLeaveGuardActive()).toBe(true);
    expect(leaveGuardMessage()).toBe('a');
    a();
    expect(isLeaveGuardActive()).toBe(false);
  });

  it('notifies subscribers on register and release', () => {
    const fn = vi.fn();
    const unsubscribe = subscribeLeaveGuard(fn);
    const release = registerLeaveGuard();
    release();
    expect(fn).toHaveBeenCalledTimes(2);
    unsubscribe();
    registerLeaveGuard()();
    expect(fn).toHaveBeenCalledTimes(2);
  });
});

describe('history navigation while a guard is up', () => {
  it('never stops Back or Forward while no secret is on screen', () => {
    expect(blocksHistoryNavigation('POP')).toBe(false);
    expect(blocksHistoryNavigation('PUSH')).toBe(false);
    expect(blocksHistoryNavigation('REPLACE')).toBe(false);
  });

  it('stops Back and Forward while a guard is up, and only those', () => {
    const release = registerLeaveGuard('Copy the token first.');
    expect(blocksHistoryNavigation('POP')).toBe(true);
    // The shell's links, the palette and the tabs refuse on their own; the
    // page's own query-string updates must keep working.
    expect(blocksHistoryNavigation('PUSH')).toBe(false);
    expect(blocksHistoryNavigation('REPLACE')).toBe(false);
    release();
    expect(blocksHistoryNavigation('POP')).toBe(false);
  });

  it('keeps stopping Back until the last guard is released', () => {
    const a = registerLeaveGuard('a');
    const b = registerLeaveGuard('b');
    a();
    expect(blocksHistoryNavigation('POP')).toBe(true);
    b();
    expect(blocksHistoryNavigation('POP')).toBe(false);
  });
});
