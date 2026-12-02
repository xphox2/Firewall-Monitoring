import { useEffect, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { AlertTriangle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Field } from '@/components/ui/field';
import { formatDateTime } from '@/lib/utils';
import type { RetiredNameClash } from '@/lib/device-name-clash';

/**
 * The "this name belongs to a retired device" choice.
 *
 * Names are unique among ACTIVE devices only, so a create whose name a
 * retired device still holds is refused with a 409 that names the retired
 * device (internal/api/handlers/handlers_devices.go — CreateDevice,
 * ~:112-172). The operator then chooses:
 *
 *   - RESTORE the retired device with the settings from the form. The
 *     device keeps its id and its history; the settings from the form are
 *     applied to it.
 *   - CREATE A NEW device that REUSES the name. The create is re-posted
 *     with `reuse_name: true`; the retired device keeps its own history.
 *   - CANCEL, which leaves the form open so another name can be picked.
 *
 * This is V1's `AC.choose` (cmd/api/static/js/admin-common.js:1326-1338,
 * called from cmd/api/static/js/admin-main.js:3313).
 */
export function NameClashDialog({
  open,
  onOpenChange,
  clash,
  deviceName,
  pending = false,
  onRestore,
  onCreateNew,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** What the server told us about the retired device. */
  clash: RetiredNameClash | null;
  /** The name the operator tried to use. */
  deviceName: string;
  pending?: boolean;
  /** Restore the retired device and apply the form's settings to it. */
  onRestore: () => void;
  /** Create a NEW device that reuses the name. */
  onCreateNew: () => void;
}) {
  const contentRef = useRef<HTMLDivElement>(null);

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/65 backdrop-blur-[1px]" />
        <Dialog.Content
          ref={contentRef}
          tabIndex={-1}
          className="fixed left-1/2 top-1/2 z-[60] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-bg-card p-5 shadow-2xl focus:outline-hidden"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            contentRef.current?.focus();
          }}
        >
          <div className="flex items-start gap-3">
            <div className="rounded-full bg-sig-warn/15 p-2 text-sig-warn-text">
              <AlertTriangle className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <Dialog.Title className="font-display text-sm font-bold text-text">
                That name belongs to a retired device
              </Dialog.Title>
              <Dialog.Description className="mt-1 text-xs leading-relaxed text-text-dim">
                A retired device named &ldquo;{deviceName}&rdquo; exists
                {clash?.retiredAt ? ` (retired ${formatDateTime(clash.retiredAt)})` : ''}
                , and its history is preserved under it. Restore it and apply these settings, or
                create a new device that reuses the name.
                {clash?.retiredCount && clash.retiredCount > 1
                  ? ` ${clash.retiredCount} retired devices share this name; Restore applies to the most recently retired one.`
                  : ''}
              </Dialog.Description>
            </div>
          </div>

          <div className="mt-5 flex flex-col gap-2">
            <Button onClick={onRestore} disabled={pending}>
              Restore the retired device
            </Button>
            <Button variant="secondary" onClick={onCreateNew} disabled={pending}>
              Create a new device and reuse the name
            </Button>
            <Dialog.Close asChild>
              <Button variant="ghost" disabled={pending}>
                Cancel
              </Button>
            </Dialog.Close>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/**
 * The rename a restore has to be given.
 *
 * Restoring a device whose name an ACTIVE device holds meanwhile is refused
 * with a 409 "device name already in use"
 * (internal/api/handlers/handlers_devices.go — RestoreDevice). The console
 * then asks for a new name and re-posts the restore with it, so the restore
 * and the rename land in one statement (V1:
 * cmd/api/static/js/admin-device-detail.js:237-256).
 */
export function RenameOnRestoreDialog({
  open,
  onOpenChange,
  defaultName,
  pending = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The name offered as the default. */
  defaultName: string;
  pending?: boolean;
  /** Called with the new name. */
  onConfirm: (name: string) => void;
}) {
  const [name, setName] = useState(defaultName);
  const contentRef = useRef<HTMLDivElement>(null);

  // Re-seed the field whenever the dialog opens, so a second conflict starts
  // from the default again instead of the previous attempt.
  useEffect(() => {
    if (open) setName(defaultName);
  }, [open, defaultName]);

  const submit = () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    onConfirm(trimmed);
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/65 backdrop-blur-[1px]" />
        <Dialog.Content
          ref={contentRef}
          tabIndex={-1}
          className="fixed left-1/2 top-1/2 z-[60] w-[calc(100vw-2rem)] max-w-md -translate-x-1/2 -translate-y-1/2 rounded-xl border border-border bg-bg-card p-5 shadow-2xl focus:outline-hidden"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            contentRef.current?.focus();
          }}
        >
          <Dialog.Title className="font-display text-sm font-bold text-text">
            Rename on restore
          </Dialog.Title>
          <Dialog.Description className="mt-1 text-xs leading-relaxed text-text-dim">
            That name is now used by an active device. Enter a new name for the restored device.
          </Dialog.Description>

          <form
            className="mt-4 space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              submit();
            }}
          >
            <Field label="New device name">
              <Input
                mono
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                autoComplete="off"
              />
            </Field>
            <div className="flex justify-end gap-2">
              <Dialog.Close asChild>
                <Button variant="secondary" disabled={pending}>
                  Cancel
                </Button>
              </Dialog.Close>
              <Button type="submit" disabled={pending || !name.trim()}>
                {pending ? 'Restoring…' : 'Restore'}
              </Button>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
