import { cn } from '@/lib/utils';

type StatusDotState = 'online' | 'offline' | 'pending' | 'muted';

export interface StatusDotProps {
  state: StatusDotState;
  className?: string;
  /**
   * Text for assistive technology. The dot is decorative on its own - a
   * coloured circle tells a screen-reader user nothing - so a label is
   * required unless adjacent text already says the same thing.
   */
  label?: string;
}

/**
 * The status dot.
 *
 * An 8px circle (`.pulse-dot`) that pulses while the state is live or
 * pending.
 *
 * The glow colour is per-state: a hard-coded green glow made the amber
 * `.pending` dot glow green.
 *
 * `muted` is for a state that is not live at all — a retired device. It is
 * grey and does not pulse.
 */
export function StatusDot({ state, className, label }: StatusDotProps) {
  return (
    <span
      className={cn('pulse-dot', state, className)}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    />
  );
}
