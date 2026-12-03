import { useEffect, useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { PlugZap } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import { useRouteGate } from '@/lib/role-gate';
import { cn } from '@/lib/utils';
import {
  probeTestBody,
  probeTestDraft,
  probeTestFailure,
  probeTestKey,
  probeTestProblem,
  probeTestResult,
  type ProbeTestDraft,
  type ProbeTestOutcome,
} from '@/lib/probe-test';
import { Field } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';

/**
 * "Test connection": the server opens a TCP connection to the collector's
 * listen address. The address and port start from what the collector
 * registered and can be changed for the test; they are not saved.
 */
export function ProbeConnectionTest({
  probe,
}: {
  probe: { id: number; listen_address?: string; listen_port?: number } | null;
}) {
  const gate = useRouteGate('POST', '/admin/api/probes/test');
  const [draft, setDraft] = useState<ProbeTestDraft>(() => probeTestDraft(probe));
  const [outcome, setOutcome] = useState<ProbeTestOutcome | null>(null);
  // The key of what is on screen now. A test in flight keeps the key it was
  // sent with, and its answer is dropped when the two no longer match: a slow
  // answer about the previous collector or address must not be shown as this
  // one's.
  const currentKey = useRef(probeTestKey(probe?.id, draft));
  currentKey.current = probeTestKey(probe?.id, draft);

  const testMutation = useMutation({
    mutationFn: async ({ body }: { body: ReturnType<typeof probeTestBody>; key: string }) =>
      apiFetch<unknown>('/admin/api/probes/test', { method: 'POST', body }),
    onSuccess: (res, vars) => {
      if (vars.key === currentKey.current) setOutcome(probeTestResult(res));
    },
    onError: (err, vars) => {
      if (vars.key === currentKey.current) setOutcome(probeTestFailure(err));
    },
  });
  const { reset: resetTest } = testMutation;

  // Another collector, another address: the previous answer is not its own,
  // and neither is a test still in flight (reset frees the button for it).
  useEffect(() => {
    setDraft(probeTestDraft(probe));
    setOutcome(null);
    resetTest();
  }, [probe?.id, probe?.listen_address, probe?.listen_port, resetTest]);

  const editDraft = (patch: Partial<ProbeTestDraft>) => {
    setDraft((d) => ({ ...d, ...patch }));
    setOutcome(null);
    resetTest();
  };

  const problem = probeTestProblem(draft);

  return (
    <section className="space-y-2 rounded-lg border border-border bg-bg-panel p-3" data-testid="probe-connection-test">
      <div>
        <h3 className="text-xs font-semibold text-text">Test connection</h3>
        <p className="text-[11px] text-text-faint">
          The server connects to the collector&apos;s listen address. Only public addresses can be tested.
        </p>
      </div>
      <div className="grid grid-cols-[1fr_6rem] gap-2">
        <Field label="Listen address">
          <Input
            mono
            type="text"
            value={draft.address}
            onChange={(e) => editDraft({ address: e.target.value })}
            placeholder="203.0.113.10"
            maxLength={255}
          />
        </Field>
        <Field label="Port">
          <Input
            mono
            type="text"
            inputMode="numeric"
            value={draft.port}
            onChange={(e) => editDraft({ port: e.target.value })}
          />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="secondary"
          disabled={!gate.allowed || problem !== null || testMutation.isPending}
          title={gate.reason ?? problem ?? 'Open a TCP connection from the server to this address'}
          onClick={() => testMutation.mutate({ body: probeTestBody(draft), key: probeTestKey(probe?.id, draft) })}
        >
          <PlugZap className="h-3.5 w-3.5" />
          {testMutation.isPending ? 'Testing…' : 'Test connection'}
        </Button>
        {problem && draft.address ? <span className="text-[11px] text-text-faint">{problem}</span> : null}
      </div>
      {outcome ? (
        <div
          role="status"
          data-testid="probe-test-outcome"
          className={cn(
            'rounded-lg border px-3 py-2 text-[11px]',
            outcome.tone === 'ok' && 'border-sig-ok/40 bg-sig-ok/10 text-sig-ok-text',
            outcome.tone === 'warn' && 'border-sig-warn/40 bg-sig-warn/10 text-sig-warn-text',
            outcome.tone === 'crit' && 'border-sig-crit/40 bg-sig-crit/10 text-sig-crit-text',
          )}
        >
          <p className="font-semibold">{outcome.title}</p>
          <p className="mt-0.5">{outcome.detail}</p>
        </div>
      ) : null}
    </section>
  );
}
