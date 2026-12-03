import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import { Input, Select, Textarea } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';
import { useRouteGate } from '@/lib/role-gate';
import {
  TFTP_HELP,
  probeDraft,
  probeDraftValid,
  probeUpdateBody,
  type ProbeDraft,
  type ProbeRecord,
} from '@/lib/probe-list';
import { ProbeConnectionTest } from './probe-connection-test';

interface SiteOption {
  id: number;
  name: string;
}

export interface ProbeEditDrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The probe being edited, or null. */
  probe: ProbeRecord | null;
}

/**
 * Edit a collector probe.
 *
 * The server's PUT /admin/api/probes/:id accepts `name`, `site_id`,
 * `description` and `tftp_server_ip` (handlers_probes.go:179). The TFTP
 * address is the one the FortiGates use to reach this collector for their
 * configuration backups — before this drawer it could not be set anywhere.
 */
export function ProbeEditDrawer({ open, onOpenChange, probe }: ProbeEditDrawerProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const saveGate = useRouteGate('PUT', '/admin/api/probes/:id');
  const [draft, setDraft] = useState<ProbeDraft>({
    name: '',
    site_id: 0,
    description: '',
    tftp_server_ip: '',
  });

  const { data: sitesList } = useQuery({
    queryKey: ['sites'],
    queryFn: () => apiFetch<SiteOption[]>('/admin/api/sites'),
    enabled: open,
  });
  const sites = sitesList ?? [];

  // The draft follows the probe being edited, and starts over each time the
  // drawer opens: reopening the same row after Cancel must not show the
  // edits that were abandoned.
  useEffect(() => {
    if (open && probe) setDraft(probeDraft(probe));
  }, [open, probe]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      if (!probe) return;
      return apiFetch<ProbeRecord>(`/admin/api/probes/${probe.id}`, {
        method: 'PUT',
        body: probeUpdateBody(draft),
      });
    },
    onSuccess: () => {
      toast({ title: 'Collector updated', variant: 'success' });
      queryClient.invalidateQueries({ queryKey: ['probes'] });
      onOpenChange(false);
    },
    onError: (err: Error) => {
      toast({ title: 'Could not save the collector', description: err.message, variant: 'error' });
    },
  });

  return (
    <SlideOverDrawer
      open={open}
      onOpenChange={onOpenChange}
      title={probe ? `Edit collector: ${probe.name}` : 'Edit collector'}
      subtitle="The name, the site and the address the FortiGates reach this collector at."
      size="md"
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="secondary" type="button" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={
              !probe || !probeDraftValid(draft) || saveMutation.isPending || !saveGate.allowed
            }
            title={saveGate.reason}
            onClick={() => saveMutation.mutate()}
          >
            {saveMutation.isPending ? 'Saving…' : 'Save collector'}
          </Button>
        </div>
      }
    >
      <div className="space-y-4">
        <Field label="Collector name">
          <Input
            type="text"
            value={draft.name}
            onChange={(e) => setDraft((p) => ({ ...p, name: e.target.value }))}
            maxLength={255}
            placeholder="nyc-office-probe"
          />
        </Field>

        <Field label="Site" hint="The site this collector belongs to.">
          <Select
            value={String(draft.site_id || '')}
            onChange={(e) =>
              setDraft((p) => ({ ...p, site_id: Number(e.target.value) || 0 }))
            }
          >
            <option value="">No site</option>
            {sites.map((site) => (
              <option key={site.id} value={site.id}>
                {site.name}
              </option>
            ))}
          </Select>
        </Field>

        <Field label="Description">
          <Textarea
            className="p-2.5"
            rows={3}
            value={draft.description}
            onChange={(e) => setDraft((p) => ({ ...p, description: e.target.value }))}
            maxLength={1000}
            placeholder="What this collector collects and where it sits"
          />
        </Field>

        <Field label="TFTP server IP" hint={TFTP_HELP}>
          <Input
            mono
            type="text"
            value={draft.tftp_server_ip}
            onChange={(e) => setDraft((p) => ({ ...p, tftp_server_ip: e.target.value }))}
            maxLength={255}
            placeholder="192.0.2.10"
          />
        </Field>

        <ProbeConnectionTest probe={probe} />
      </div>
    </SlideOverDrawer>
  );
}
