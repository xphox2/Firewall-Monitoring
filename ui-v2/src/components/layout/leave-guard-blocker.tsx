import { useSyncExternalStore } from 'react';
import { useBlocker } from 'react-router';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  DEFAULT_LEAVE_GUARD_MESSAGE,
  blocksHistoryNavigation,
  leaveGuardMessage,
  subscribeLeaveGuard,
} from '@/lib/leave-guard';

/**
 * Holds the browser's Back and Forward buttons while a one-time secret is on
 * screen.
 *
 * The page that shows the secret registers a leave guard; this component,
 * mounted once inside the router, turns a history traversal during that time
 * into a question. The router has already put the address back when the
 * dialog opens, so "Stay" changes nothing and the secret stays on screen;
 * "Leave" finishes the traversal the operator asked for.
 *
 * The blocker reads the guard registry when the navigation happens, so it
 * never stops Back while no guard is up.
 */
export function LeaveGuardBlocker() {
  const message = useSyncExternalStore(subscribeLeaveGuard, leaveGuardMessage);
  const blocker = useBlocker(({ historyAction }) => blocksHistoryNavigation(historyAction));
  const blocked = blocker.state === 'blocked';

  return (
    <ConfirmDialog
      open={blocked}
      onOpenChange={(open) => {
        if (!open && blocker.state === 'blocked') blocker.reset();
      }}
      title="Leave this page?"
      description={`${message ?? DEFAULT_LEAVE_GUARD_MESSAGE} It cannot be shown again once you leave.`}
      confirmLabel="Leave"
      cancelLabel="Stay"
      destructive
      onConfirm={() => {
        if (blocker.state === 'blocked') blocker.proceed();
      }}
    />
  );
}
