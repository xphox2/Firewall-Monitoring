import type { LinkNodeModel } from '@/lib/ipsec-wizard';

/**
 * The wizard's link diagram: the two devices as cards - vendor, name, the
 * address each is reached on, the interface it leaves by, and whether it sits
 * behind NAT and dials out - joined by the link, labelled with the IKE
 * version and the mode. It is the classic wizard's schematic
 * (cmd/api/static/js/admin-ipsec.js `renderSchematic` / `nodeHtml`), drawn
 * from the same form state the intent is built from, so it shows the design
 * as it will be saved.
 */
export function IpsecLinkDiagram({
  a,
  b,
  spanLabel,
}: {
  a: LinkNodeModel;
  b: LinkNodeModel;
  spanLabel: string;
}) {
  return (
    <figure
      className="flex flex-col items-stretch gap-2 rounded-lg border border-border bg-bg-panel p-3 sm:flex-row sm:items-center"
      aria-label={`${a.name} to ${b.name}, ${spanLabel}`}
    >
      <LinkNodeCard node={a} end="A" />
      <div className="flex min-w-[7rem] flex-1 flex-col items-center gap-1 px-1" aria-hidden="true">
        <span className="font-mono text-[10px] text-text-dim">{spanLabel}</span>
        <span className="block h-0 w-full border-t-2 border-accent" />
      </div>
      <LinkNodeCard node={b} end="B" />
    </figure>
  );
}

function LinkNodeCard({ node, end }: { node: LinkNodeModel; end: 'A' | 'B' }) {
  return (
    <div className="min-w-0 rounded-md border border-border bg-bg-card px-3 py-2 sm:w-48">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate font-mono text-[10px] uppercase text-text-faint">{node.vendor}</span>
        <span className="text-[10px] text-text-faint">End {end}</span>
      </div>
      <div className="truncate text-xs font-semibold text-text" title={node.name}>
        {node.name}
      </div>
      <div className="truncate font-mono text-[11px] text-text-dim" title={node.address}>
        {node.address}
      </div>
      {node.meta.length > 0 ? (
        <div className="mt-0.5 text-[10px] text-text-faint">{node.meta.join(' · ')}</div>
      ) : null}
    </div>
  );
}
