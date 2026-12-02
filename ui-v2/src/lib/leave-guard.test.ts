import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_LEAVE_GUARD_MESSAGE,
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
