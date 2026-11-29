import React from 'react';
import { Filter, Search } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Input, Select, type InputProps, type SelectProps } from '@/components/ui/input';

/**
 * The compact controls of a filter bar.
 *
 * The `Select` and `Input` primitives are form controls: full width, with a
 * form's padding. In a wrapping filter row a full-width select takes a whole
 * line to itself, which is how the event, syslog and alert bars came to be
 * one control per row. These are the same primitives sized for a row: as
 * wide as their content, 28px high, and capped so one long device name
 * cannot push the rest of the bar onto another line.
 */
export function FilterSelect({ className, ...props }: SelectProps) {
  return (
    <Select
      className={cn('h-7 w-auto min-w-24 max-w-[220px] py-0 px-2 text-[11px]', className)}
      {...props}
    />
  );
}

export function FilterInput({ className, ...props }: InputProps) {
  return <Input className={cn('h-7 w-36 py-0 px-2 text-[11px]', className)} {...props} />;
}

export interface FilterSearchProps {
  value: string;
  onChange: (next: string) => void;
  placeholder: string;
  /** The search box has no visible label, so it must be given a name. */
  ariaLabel: string;
  mono?: boolean;
  type?: 'text' | 'search';
}

/**
 * The free-text box: it grows into the row's spare width, up to a cap, so it
 * does not end up wider than all the other filters together.
 */
export function FilterSearch({
  value,
  onChange,
  placeholder,
  ariaLabel,
  mono = false,
  type = 'text',
}: FilterSearchProps) {
  return (
    <div className="relative min-w-[200px] max-w-[360px] flex-1">
      <Search
        className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-faint"
        aria-hidden="true"
      />
      <Input
        type={type}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        mono={mono}
        className="h-7 py-0 pl-8 pr-3 text-[11px]"
      />
    </div>
  );
}

/** A button the height of the bar's controls: Clear, Re-render. */
export function FilterButton({
  className,
  type = 'button',
  ...props
}: React.ComponentPropsWithRef<'button'>) {
  return (
    <button
      type={type}
      className={cn(
        'inline-flex h-7 items-center gap-1 rounded-md border border-border bg-bg-panel px-2.5 py-0',
        'text-[11px] text-text-dim hover:text-text',
        'focus:outline-hidden focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-2 focus-visible:outline-accent',
        className,
      )}
      {...props}
    />
  );
}

export interface FilterBarProps {
  children: React.ReactNode;
  testId?: string;
  className?: string;
}

/** The bar itself: one wrapping row of compact controls. */
export function FilterBar({ children, testId, className }: FilterBarProps) {
  return (
    <div
      data-testid={testId}
      className={cn(
        'flex flex-wrap items-center gap-1.5 rounded-lg border border-border bg-bg-card px-2.5 py-2',
        className,
      )}
    >
      <Filter className="ml-0.5 h-3.5 w-3.5 text-text-faint" aria-hidden="true" />
      {children}
    </div>
  );
}
