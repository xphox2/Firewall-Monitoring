export interface FilterChip {
  key: string;
  /** What the chip says: "Device: fw-01", "Severity: critical". */
  label: string;
  onRemove: () => void;
}

/**
 * The active filters at a glance, each removable on its own, plus Clear all.
 * (V1's filter chip strip, `admin-controls.js`.) Renders nothing when no
 * filter is set.
 */
export function FilterChips({
  chips,
  onClearAll,
  testId,
}: {
  chips: FilterChip[];
  onClearAll?: () => void;
  testId?: string;
}) {
  if (chips.length === 0) return null;
  return (
    <div
      role="group"
      className="flex flex-wrap items-center gap-1.5"
      aria-label="Active filters"
      data-testid={testId}
    >
      {chips.map((chip) => (
        <button
          key={chip.key}
          type="button"
          onClick={chip.onRemove}
          aria-label={`Remove filter ${chip.label}`}
          className="inline-flex max-w-[280px] items-center gap-1 rounded-full border border-border bg-bg-panel px-2 py-0.5 text-[11px] text-text-dim hover:text-text"
        >
          <span className="truncate">{chip.label}</span>
          <span aria-hidden="true">×</span>
        </button>
      ))}
      {onClearAll ? (
        <button
          type="button"
          onClick={onClearAll}
          className="text-[11px] font-medium text-accent-text underline-offset-2 hover:underline"
        >
          Clear all
        </button>
      ) : null}
    </div>
  );
}
