import { useEffect } from 'react';

/**
 * The "do not leave yet" guard.
 *
 * Some screens show a value the server will never show again: one-time
 * recovery codes, a freshly minted API token, a collector registration key.
 * A reload, a closed tab or a jump through the command palette discards it
 * for good. While such a value is on screen the page registers a guard here:
 *
 *   - the browser asks before a reload or a closed tab (`beforeunload`);
 *   - the command palette refuses to open and says why (it reads
 *     `leaveGuardMessage()`), and so do the shell's navigation links;
 *   - the browser's Back and Forward buttons stop at a "leave this page?"
 *     dialog (`LeaveGuardBlocker`, through react-router's `useBlocker` and
 *     `blocksHistoryNavigation` below).
 *
 * The registry is module state on purpose: the palette and the shell are far
 * from the panel that owns the secret, and a context would have to wrap the
 * whole tree for one boolean.
 */

export const DEFAULT_LEAVE_GUARD_MESSAGE =
  'A one-time secret is still on screen. Save it before leaving this page.';

const guards = new Map<symbol, string>();
const listeners = new Set<() => void>();

function notify() {
  listeners.forEach((fn) => fn());
}

/** Registers a guard and returns the function that removes it. */
export function registerLeaveGuard(message: string = DEFAULT_LEAVE_GUARD_MESSAGE): () => void {
  const key = Symbol('leave-guard');
  guards.set(key, message || DEFAULT_LEAVE_GUARD_MESSAGE);
  notify();
  return () => {
    if (guards.delete(key)) notify();
  };
}

/** True while any screen holds a one-time secret. */
export function isLeaveGuardActive(): boolean {
  return guards.size > 0;
}

/** The message of the most recent guard, or null when nothing is guarded. */
export function leaveGuardMessage(): string | null {
  let last: string | null = null;
  for (const message of guards.values()) last = message;
  return last;
}

/**
 * Whether a router navigation must stop for the leave dialog.
 *
 * Only a history traversal is stopped here: the browser's Back and Forward
 * buttons (react-router's `POP`). The console's own links, tabs and command
 * palette already refuse to leave while a guard is up, and say why; stopping
 * their PUSH or REPLACE here as well would ask twice. A traversal that leaves
 * the console's document altogether never reaches the router — the browser's
 * `beforeunload` prompt covers that one.
 */
export function blocksHistoryNavigation(historyAction: string): boolean {
  return historyAction === 'POP' && isLeaveGuardActive();
}

/** Subscribes to guard changes (for `useSyncExternalStore`). */
export function subscribeLeaveGuard(fn: () => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/**
 * Guards the page while `active` is true.
 *
 * ```
 * useLeaveGuard(mintedSecret !== null && !saved, 'Copy the token first.');
 * ```
 */
export function useLeaveGuard(active: boolean, message?: string): void {
  useEffect(() => {
    if (!active) return;
    const release = registerLeaveGuard(message);
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      // Chrome only shows the prompt when returnValue is set.
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => {
      window.removeEventListener('beforeunload', onBeforeUnload);
      release();
    };
  }, [active, message]);
}
