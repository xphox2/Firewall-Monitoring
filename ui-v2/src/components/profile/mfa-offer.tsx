import { useEffect, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { ShieldCheck } from 'lucide-react';
import { apiFetch, ApiError, type MeResponse } from '@/lib/api';
import { markMfaOffered, mfaAlreadyOffered, shouldOfferMfa } from '@/lib/mfa-offer';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';

/**
 * The two-factor onboarding offer.
 *
 * An account without 2FA is asked ONCE per sign-in whether it wants to set
 * it up. "Not now" asks again at the next sign-in; "Don't ask again" needs
 * an explicit acknowledgement of the risk and is recorded on the server
 * (`POST /admin/api/me/mfa-decline`), so the decline is a deliberate,
 * audit-visible act. The profile page keeps a banner either way.
 */
export function MfaOnboardingOffer({
  me,
  onSetUp,
  onDeclined,
}: {
  me: MeResponse | undefined;
  /** Opens the profile's setup wizard. */
  onSetUp: () => void;
  /** The decline was recorded; the session should be re-read. */
  onDeclined: () => void;
}) {
  const { toast } = useToast();
  const [open, setOpen] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [declining, setDeclining] = useState(false);
  const contentRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!shouldOfferMfa(me, mfaAlreadyOffered())) return;
    markMfaOffered();
    setOpen(true);
  }, [me]);

  const decline = async () => {
    setDeclining(true);
    try {
      await apiFetch('/admin/api/me/mfa-decline', {
        method: 'POST',
        body: { acknowledge_risk: true },
      });
      toast({
        title: '2FA enrollment declined',
        description: 'You can enable it at any time from your profile.',
        variant: 'info',
      });
      setOpen(false);
      onDeclined();
    } catch (err) {
      toast({
        title: 'Could not record the decline',
        description: err instanceof ApiError || err instanceof Error ? err.message : 'Request failed',
        variant: 'error',
      });
    } finally {
      setDeclining(false);
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/65 backdrop-blur-[1px]" />
        <Dialog.Content
          ref={contentRef}
          tabIndex={-1}
          data-testid="mfa-offer"
          className="fixed left-1/2 top-1/2 z-[60] w-[calc(100vw-2rem)] max-w-md -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-bg-card p-5 shadow-2xl focus:outline-hidden"
          onOpenAutoFocus={(event) => {
            // Focus the panel, not a button: Enter must not pick an answer
            // by reflex.
            event.preventDefault();
            contentRef.current?.focus();
          }}
        >
          <div className="flex items-start gap-3">
            <div className="rounded-full bg-accent/15 p-2 text-accent-text">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <Dialog.Title className="font-display text-sm font-bold text-text">
                Protect your account with two-factor authentication
              </Dialog.Title>
              <Dialog.Description className="mt-1 text-xs leading-relaxed text-text-dim">
                Without it, a stolen password alone is enough to sign in to this console. Setup
                takes about a minute: scan a code with an authenticator app, confirm one code, and
                save ten one-time recovery codes.
              </Dialog.Description>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap justify-end gap-2">
            <Dialog.Close asChild>
              <Button variant="secondary">Not now</Button>
            </Dialog.Close>
            <Button
              onClick={() => {
                setOpen(false);
                onSetUp();
              }}
            >
              Set up 2FA
            </Button>
          </div>

          <div className="mt-4 space-y-2 border-t border-border pt-3">
            <label className="flex items-start gap-2 text-[11px] text-text-dim">
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(e) => setAcknowledged(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0 rounded accent-accent"
              />
              <span>
                I understand the risk of signing in with a password only, and do not want to be
                asked again.
              </span>
            </label>
            <Button
              variant="secondary"
              size="sm"
              disabled={!acknowledged || declining}
              onClick={() => void decline()}
            >
              {declining ? 'Recording…' : "Don't ask again"}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
