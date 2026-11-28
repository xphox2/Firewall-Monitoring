import { cn, countryCodeToFlag } from '@/lib/utils';

export interface FlagProps {
  code: string | null | undefined;
  className?: string;
}

/**
 * Country flag glyph rendered in the self-hosted `Twemoji Country Flags` font
 * (`.fwmon-flag` from `admin-fonts.css`), so Windows browsers show the flag
 * rather than two regional-indicator letters.
 */
export function Flag({ code, className }: FlagProps) {
  const glyph = countryCodeToFlag(code);
  if (!glyph) return null;
  const upper = String(code).toUpperCase();
  return (
    <span className={cn('fwmon-flag', className)} title={upper} aria-hidden="true">
      {glyph}
    </span>
  );
}
