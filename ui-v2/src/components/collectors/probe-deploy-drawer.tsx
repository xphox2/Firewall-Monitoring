import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Copy, Key, Terminal } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';
import {
  KEY_UNAVAILABLE_NOTICE,
  buildProbeEnv,
  isRealRegistrationKey,
  issuedKeyForProbe,
  type IssuedRegistrationKey,
} from '@/lib/probe-deploy';
import { REGENERATE_KEY_WARNING } from '@/lib/probe-list';
import { ProbeConnectionTest } from './probe-connection-test';

export interface ProbeDeployDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  probe: {
    id: number;
    name?: string;
    site_id?: number | null;
    registration_key?: string;
    listen_address?: string;
    listen_port?: number;
  } | null;
  /** The server URL the collector is pointed at. */
  serverUrl: string;
  /**
   * Whether the operator may issue a new registration key.
   *
   * Issuing one is ADMIN-ONLY on the server, so a control that is visible
   * to an operator is a control that answers 403.
   */
  canIssueKey?: boolean;
  /**
   * Whether a key request is in flight.
   *
   * The answer carries the plaintext key and it lands HERE, in this
   * drawer. The caller uses this to keep the drawer mounted (and reachable)
   * while the request runs: a drawer that goes away takes the only copy of
   * the key with it, and the collector is locked out.
   */
  onPendingChange?: (pending: boolean) => void;
  /**
   * Whether a fresh (one-time) key is on screen in this drawer.
   *
   * A key issued from the drawer's own button lives only in the drawer's
   * state: the caller never sees it in `probe`. Without this the caller
   * could not tell that unmounting the drawer (a tab switch) or reloading
   * the page would throw the only copy away.
   */
  onFreshKeyChange?: (fresh: boolean) => void;
}

/**
 * The collector's deploy information.
 *
 * The legacy console had a "Deploy Info" modal that showed the environment
 * block an operator pastes into the collector, and a "Regenerate Key"
 * button for the case where the key was lost.
 *
 * The block is composed on the client — the server has no deploy-env
 * endpoint — and the key is shown ONCE, at creation: every later read
 * returns the redaction mask, so the drawer says so rather than rendering
 * the mask as if it were a copyable key.
 *
 * A regenerated key is shown IN PLACE, with a copy button, and the drawer
 * stays open until the operator says Done: the old key stops working the
 * moment the new one is issued, so the only copy of the new one must not be
 * thrown away with the drawer.
 */
export function ProbeDeployDrawer({
  open,
  onOpenChange,
  probe,
  serverUrl,
  canIssueKey = true,
  onPendingChange,
  onFreshKeyChange,
}: ProbeDeployDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [copied, setCopied] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  // The key this session issued — and the collector it was issued FOR. The
  // drawer is reused for every probe, so a key that is not tied to the
  // probe on screen would show up under the wrong collector.
  const [issuedKey, setIssuedKey] = useState<IssuedRegistrationKey | null>(null);
  // Why the drawer refused to close, if it did.
  const [closeHint, setCloseHint] = useState<string | null>(null);

  /*
   * The key that belongs to the collector on screen.
   *
   * Either this drawer issued it, or the caller opened the drawer with it
   * (right after a create or a row-level rotation). A list row only ever
   * carries the redaction mask, so a real key in `probe` is always a
   * one-time key — and closing on Escape or a click outside would lose it.
   */
  const issued = issuedKeyForProbe(issuedKey, probe?.id);
  const effectiveKey = issued ?? probe?.registration_key;
  const freshKey =
    issued ??
    (isRealRegistrationKey(probe?.registration_key)
      ? (probe?.registration_key as string)
      : null);

  /*
   * A key issued for another collector is not this collector's key.
   *
   * It is dropped as soon as the drawer is pointed elsewhere: a key that
   * survived the switch would be shown under a collector it does not
   * unlock.
   */
  useEffect(() => {
    if (issuedKey && issuedKey.probeId !== probe?.id) setIssuedKey(null);
  }, [issuedKey, probe?.id]);

  const env = useMemo(
    () =>
      probe
        ? buildProbeEnv({ ...probe, registration_key: effectiveKey }, serverUrl)
        : '',
    [probe, serverUrl, effectiveKey],
  );

  const hasKey = isRealRegistrationKey(effectiveKey);

  const regenerateMutation = useMutation({
    mutationFn: async (probeId: number) =>
      apiFetch<{ registration_key?: string }>(`/admin/api/probes/${probeId}/regenerate-key`, {
        method: 'POST',
      }),
    // The answer holds the plaintext key. It must not outlive the drawer in
    // the mutation cache, so the entry is dropped as soon as nothing is
    // watching it.
    gcTime: 0,
    onSuccess: (res, probeId) => {
      // The confirmation has done its job: the key is shown in the drawer.
      setConfirmOpen(false);
      const key = res?.registration_key;
      // Whatever the drawer said while the request ran ("wait for it") is
      // no longer true.
      setCloseHint(null);
      if (!key) {
        toast({
          title: 'Registration key issued',
          description: 'The server did not return the key.',
          variant: 'warning',
        });
        return;
      }
      // The drawer STAYS OPEN: the key is shown once and this screen is the
      // only copy of it. It is tied to the collector it was issued for.
      setIssuedKey({ probeId, key });
      setCopied(false);
      setCopiedKey(false);
      setCloseHint(null);
      queryClient.invalidateQueries({ queryKey: ['probes'] });
      toast({
        title: 'Registration key issued',
        description: 'Copy it now — it is shown once. The old key no longer works.',
        variant: 'success',
      });
    },
    onError: (err: Error) => {
      // The confirmation stays open: the operator has to read the failure
      // and dismiss it, and the drawer is still there to retry from.
      //
      // The close hint is dropped: "the key is being issued — wait for it"
      // is false once the request has failed, and it would sit in the
      // footer of a drawer that can now be closed.
      setCloseHint(null);
      toast({
        title: 'Could not issue a registration key',
        description: err.message,
        variant: 'error',
      });
    },
  });

  /*
   * The caller has to know that a key request is running.
   *
   * The answer lands in this drawer, so the drawer must not be unmounted
   * while it runs: the key would be issued and nobody would ever see it.
   */
  useEffect(() => {
    onPendingChange?.(regenerateMutation.isPending);
    return () => onPendingChange?.(false);
  }, [regenerateMutation.isPending, onPendingChange]);

  // The same for a fresh key: while the only copy is on screen the caller
  // must keep the drawer mounted and guard the page.
  const hasFreshKey = Boolean(freshKey);
  useEffect(() => {
    onFreshKeyChange?.(hasFreshKey);
    return () => onFreshKeyChange?.(false);
  }, [hasFreshKey, onFreshKeyChange]);

  const copy = async (text: string, which: 'env' | 'key') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'env') setCopied(true);
      else setCopiedKey(true);
      window.setTimeout(() => {
        if (which === 'env') setCopied(false);
        else setCopiedKey(false);
      }, 2000);
    } catch {
      toast({
        title: 'Could not copy',
        description: 'Select the text and copy it manually.',
        variant: 'warning',
      });
    }
  };

  /*
   * The drawer refuses to close in two situations.
   *
   * While a key request is in flight: the answer lands in THIS drawer, and
   * a drawer that goes away takes the only copy of the key with it — the
   * collector would be locked out and the key lost.
   *
   * While the only copy of a fresh key is on screen: the operator has to
   * press Done.
   */
  const requestClose = (next: boolean) => {
    if (!next) {
      if (regenerateMutation.isPending) {
        setCloseHint('The registration key is being issued — wait for it.');
        return;
      }
      if (freshKey) {
        setCloseHint('Copy the key, then press Done — it is shown once.');
        return;
      }
      setIssuedKey(null);
      setCloseHint(null);
    }
    onOpenChange(next);
  };

  // Done: the operator has the key.
  //
  // The state is cleared AND the mutation is reset: the mutation's cached
  // answer holds the plaintext key as well, so it has to go with the state
  // that showed it. (The mutation carries `gcTime: 0`, so nothing is left
  // behind in the cache once the drawer is gone either.)
  const done = () => {
    setIssuedKey(null);
    setCloseHint(null);
    setCopied(false);
    setCopiedKey(false);
    regenerateMutation.reset();
    onOpenChange(false);
  };

  return (
    <>
      <SlideOverDrawer
        open={open}
        onOpenChange={requestClose}
        title="Deploy Info"
        subtitle="The environment the collector reads."
        size="lg"
        footer={
          freshKey || closeHint ? (
            <div className="flex items-center justify-end gap-2">
              {closeHint ? (
                <span className="text-[11px] text-sig-warn-text" role="alert">
                  {closeHint}
                </span>
              ) : null}
              {freshKey ? (
                <Button type="button" onClick={done}>
                  Done
                </Button>
              ) : null}
            </div>
          ) : undefined
        }
      >
        <div className="space-y-4">
          {freshKey ? (
            <div
              className="rounded-md border border-sig-ok/40 bg-sig-ok/10 p-3 text-xs"
              role="status"
            >
              <div className="font-semibold text-sig-ok-text">
                New registration key — this is the only copy
              </div>
              <div className="mt-1 break-all font-mono text-text">{freshKey}</div>
              <div className="mt-2 flex items-center gap-2">
                <Button
                  variant="secondary"
                  type="button"
                  onClick={() => void copy(freshKey, 'key')}
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  {copiedKey ? 'Key copied' : 'Copy key'}
                </Button>
                <span className="text-[11px] text-text-faint">
                  Any earlier key of this collector no longer works.
                </span>
              </div>
            </div>
          ) : null}

          <div>
            <div className="mb-1 text-xs font-semibold text-text">Registration key</div>
            <div className="rounded-md border border-border bg-bg-panel px-3 py-2 font-mono text-xs text-text">
              {hasKey ? effectiveKey : KEY_UNAVAILABLE_NOTICE}
            </div>
          </div>

          <div>
            <div className="mb-1 flex items-center justify-between">
              <div className="text-xs font-semibold text-text">Environment</div>
              <button
                type="button"
                onClick={() => void copy(env, 'env')}
                className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] text-text-dim hover:text-text"
              >
                <Copy className="h-3 w-3" />
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="overflow-x-auto rounded-md border border-border bg-bg-card p-3 font-mono text-[11px] text-text-dim">
              {env}
            </pre>
          </div>

          <div className="flex items-center gap-2 border-t border-border pt-3">
            <button
              type="button"
              // A fresh key is the only copy: issuing another one over it
              // would throw it away before the operator has taken it.
              disabled={regenerateMutation.isPending || !canIssueKey || Boolean(freshKey)}
              onClick={() => setConfirmOpen(true)}
              title={
                !canIssueKey
                  ? 'Admin role required'
                  : freshKey
                    ? 'Copy the key on screen and press Done first — issuing another one throws it away'
                    : undefined
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-panel px-3 py-1.5 text-xs font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Key className="h-3.5 w-3.5" />
              {regenerateMutation.isPending ? 'Issuing…' : 'Regenerate Key'}
            </button>
            <span className="text-[11px] text-text-faint">
              Issuing a new key invalidates the one the running collector has.
            </span>
          </div>

          <ProbeConnectionTest probe={probe} />

          <div className="rounded-md border border-border bg-bg-panel p-3">
            <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-text">
              <Terminal className="h-3.5 w-3.5 text-accent" />
              On the collector
            </div>
            <pre className="overflow-x-auto font-mono text-[11px] text-text-dim">
{`set -a
. /etc/fwmon/collector.env
set +a
fwmon-collector --once`}
            </pre>
          </div>
        </div>
      </SlideOverDrawer>

      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={(open) => {
          /*
           * The confirmation stays until the request settles.
           *
           * It used to close the moment the operator pressed the button,
           * which left the drawer free to be dismissed while the request
           * was still running: the key then arrived in a drawer nobody was
           * looking at. A pending confirmation cannot be dismissed either
           * — the rotation is already under way.
           */
          if (!open && regenerateMutation.isPending) return;
          setConfirmOpen(open);
        }}
        title="Regenerate the registration key?"
        description={REGENERATE_KEY_WARNING}
        confirmLabel="Regenerate key"
        destructive
        pending={regenerateMutation.isPending}
        onConfirm={() => {
          if (probe?.id === undefined) return;
          regenerateMutation.mutate(probe.id);
        }}
      />
    </>
  );
}
