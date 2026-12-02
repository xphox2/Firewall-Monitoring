import { useEffect, useRef, useState } from 'react';

export interface DebouncedText {
  /** What the box shows: the text as the operator typed it. */
  draft: string;
  setDraft: (next: string) => void;
  /** Commit now (Enter, blur) instead of waiting for the pause. */
  flush: () => void;
  /** True when the box holds text the validator refuses. */
  invalid: boolean;
}

/**
 * A text filter that is applied when the operator pauses, not on every key.
 *
 * `committed` is the applied value (the page keeps it in the URL); the box
 * shows a local draft and commits it after `delay` ms, on Enter or on blur.
 * A change of the applied value that did not come from the box (Back, a
 * link, Clear) replaces the draft.
 *
 * With a `validate` function, text it refuses is never committed: a
 * half-typed address would otherwise count as an active filter while the
 * request silently leaves it out.
 */
export function useDebouncedText(
  committed: string,
  commit: (next: string) => void,
  options: { delay?: number; validate?: (value: string) => boolean } = {},
): DebouncedText {
  const { delay = 400, validate } = options;
  const [draft, setDraft] = useState(committed);
  const [seen, setSeen] = useState(committed);
  if (seen !== committed) {
    setSeen(committed);
    // The page trims what it stores, so a draft that differs only by its
    // surrounding spaces is the same text: keep it, or the box would eat the
    // space the operator has just typed between two words.
    if (committed !== draft.trim()) setDraft(committed);
  }

  const commitRef = useRef(commit);
  useEffect(() => {
    commitRef.current = commit;
  }, [commit]);

  const trimmed = draft.trim();
  const acceptable = trimmed === '' || !validate || validate(trimmed);
  const pending = trimmed !== committed && acceptable;

  useEffect(() => {
    if (!pending) return undefined;
    const timer = setTimeout(() => commitRef.current(trimmed), delay);
    return () => clearTimeout(timer);
  }, [pending, trimmed, delay]);

  return {
    draft,
    setDraft,
    flush: () => {
      if (pending) commitRef.current(trimmed);
    },
    invalid: !acceptable,
  };
}
