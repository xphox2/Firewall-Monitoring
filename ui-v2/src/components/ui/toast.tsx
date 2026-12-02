import React, { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info, X, Copy, Check } from 'lucide-react';
import { cn } from '@/lib/utils';

export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
  /** Stays on screen until the operator dismisses it. */
  sticky: boolean;
}

/** How long a toast that is not sticky stays on screen. */
export const TOAST_AUTO_DISMISS_MS = 5000;

/**
 * Whether a toast stays until it is dismissed.
 *
 * An ERROR always does: a deploy, validation or conformance error can be
 * several lines long, and a message that vanishes after five seconds cannot
 * be read, let alone copied into a ticket. Anything else may opt in.
 */
export function toastIsSticky(variant: ToastVariant, sticky?: boolean): boolean {
  return variant === 'error' || sticky === true;
}

/** The most toasts on screen at once; the oldest make room. */
export const TOAST_MAX_VISIBLE = 5;

/**
 * The list after one more toast is raised.
 *
 * A sticky toast that is ALREADY on screen with the same text is not raised
 * a second time: a poll that fails every 15 seconds would otherwise stack
 * identical errors, and replacing the copy with a new element would make a
 * screen reader read the same alert again on every failure. The one on
 * screen keeps its identity and moves to the end of the list.
 */
export function nextToastItems(prev: ToastItem[], incoming: ToastItem): ToastItem[] {
  if (incoming.sticky) {
    const same = prev.find(
      (item) =>
        item.sticky &&
        item.variant === incoming.variant &&
        item.title === incoming.title &&
        item.description === incoming.description,
    );
    if (same) return [...prev.filter((item) => item !== same), same];
  }
  return [...prev.slice(-(TOAST_MAX_VISIBLE - 1)), incoming];
}

/** The text the Copy button puts on the clipboard. */
export function toastCopyText(item: { title: string; description?: string }): string {
  return item.description ? `${item.title}\n${item.description}` : item.title;
}

interface ToastContextValue {
  toast: (opts: {
    title: string;
    description?: string;
    variant?: ToastVariant;
    /** Keep the toast until it is dismissed. Errors always are. */
    sticky?: boolean;
  }) => void;
  success: (title: string, description?: string) => void;
  error: (title: string, description?: string) => void;
  warning: (title: string, description?: string) => void;
}

const ToastContext = createContext<ToastContextValue>({
  toast: () => {},
  success: () => {},
  error: () => {},
  warning: () => {},
});

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const dismiss = useCallback((id: string) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const toast = useCallback(
    ({
      title,
      description,
      variant = 'info',
      sticky,
    }: {
      title: string;
      description?: string;
      variant?: ToastVariant;
      sticky?: boolean;
    }) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const stays = toastIsSticky(variant, sticky);
      setItems((prev) => nextToastItems(prev, { id, title, description, variant, sticky: stays }));
      if (!stays) setTimeout(() => dismiss(id), TOAST_AUTO_DISMISS_MS);
    },
    [dismiss],
  );

  const success = useCallback(
    (title: string, description?: string) => toast({ title, description, variant: 'success' }),
    [toast],
  );
  const error = useCallback(
    (title: string, description?: string) => toast({ title, description, variant: 'error' }),
    [toast],
  );
  const copy = useCallback((item: ToastItem) => {
    const text = toastCopyText(item);
    const done = navigator.clipboard
      ? navigator.clipboard.writeText(text)
      : Promise.reject(new Error('clipboard unavailable'));
    void done
      .then(() => {
        setCopiedId(item.id);
        setTimeout(() => setCopiedId((current) => (current === item.id ? null : current)), 2000);
      })
      .catch(() => {
        // No clipboard outside a secure context: the text stays on screen
        // (the toast is sticky) and can be selected by hand.
      });
  }, []);

  const warning = useCallback(
    (title: string, description?: string) => toast({ title, description, variant: 'warning' }),
    [toast],
  );

  return (
    <ToastContext.Provider value={{ toast, success, error, warning }}>
      {children}
      {/*
        The toast list is NOT a live region.

        Each toast carries its own live-region role (`role="status"`, or
        `role="alert"` for an error), which is itself a live region. A live region INSIDE a live region announces the message
        TWICE: once for the container seeing new content, and once for the
        toast's own region. So the container is a positioning wrapper and
        the toast is the only live region.
      */}
      <div className="fixed top-14 right-4 z-[90] flex max-h-[calc(100dvh-4rem)] flex-col gap-2 overflow-y-auto w-[calc(100vw-2rem)] sm:w-96 pointer-events-none">
        {items.map((item) => {
          const className = cn(
            'pointer-events-auto flex shrink-0 items-start gap-3 rounded-lg border p-3.5 shadow-lg transition-all bg-bg-card border-border text-text',
            item.variant === 'success' && 'border-l-4 border-l-sig-ok',
            item.variant === 'error' && 'border-l-4 border-l-sig-crit',
            item.variant === 'warning' && 'border-l-4 border-l-sig-warn',
            item.variant === 'info' && 'border-l-4 border-l-accent',
          );
          const body = (
            <>
              {item.variant === 'success' && <CheckCircle2 className="h-4 w-4 text-sig-ok-text shrink-0 mt-0.5" />}
              {item.variant === 'error' && <XCircle className="h-4 w-4 text-sig-crit-text shrink-0 mt-0.5" />}
              {item.variant === 'warning' && <AlertTriangle className="h-4 w-4 text-sig-warn-text shrink-0 mt-0.5" />}
              {item.variant === 'info' && <Info className="h-4 w-4 text-accent shrink-0 mt-0.5" />}
              <div className="flex-1 min-w-0">
                <div className="text-xs font-semibold text-text break-words">{item.title}</div>
                {item.description && (
                  <div className="text-xs text-text-faint mt-0.5 break-words max-h-40 overflow-y-auto whitespace-pre-wrap">
                    {item.description}
                  </div>
                )}
              </div>
              {item.sticky && (
                <button
                  type="button"
                  onClick={() => copy(item)}
                  aria-label={copiedId === item.id ? 'Copied' : 'Copy message'}
                  title={copiedId === item.id ? 'Copied' : 'Copy message'}
                  className="text-text-faint hover:text-text p-1 rounded focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent"
                >
                  {copiedId === item.id ? (
                    <Check className="h-3.5 w-3.5 text-sig-ok-text" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              )}
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                aria-label="Dismiss notification"
                className="text-text-faint hover:text-text p-1 rounded focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </>
          );
          // The ONE live region per toast, announced once when it is
          // inserted. An error interrupts (an alert is assertive); every
          // other toast waits its turn (a status is polite).
          return item.variant === 'error' ? (
            <div key={item.id} role="alert" data-testid="toast" className={className}>
              {body}
            </div>
          ) : (
            <div key={item.id} role="status" data-testid="toast" className={className}>
              {body}
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext);
}
