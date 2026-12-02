import { describe, expect, it } from 'vitest';
import {
  TOAST_MAX_VISIBLE,
  nextToastItems,
  toastCopyText,
  toastIsSticky,
  type ToastItem,
} from './toast';

function item(id: string, over: Partial<ToastItem> = {}): ToastItem {
  return { id, title: 'Could not load', description: 'timeout', variant: 'error', sticky: true, ...over };
}

describe('toasts', () => {
  it('keeps errors until dismissed', () => {
    expect(toastIsSticky('error')).toBe(true);
    expect(toastIsSticky('success')).toBe(false);
    expect(toastIsSticky('info', true)).toBe(true);
  });

  it('does not stack an error that is already on screen', () => {
    let list: ToastItem[] = [];
    for (let i = 0; i < 20; i += 1) list = nextToastItems(list, item(`poll-${i}`));
    expect(list).toHaveLength(1);
    // The element on screen keeps its identity, so it is not announced again.
    expect(list[0].id).toBe('poll-0');
  });

  it('moves the repeated error to the end', () => {
    const first = item('a');
    const other = item('b', { title: 'Other' });
    const list = nextToastItems([first, other], item('c'));
    expect(list.map((t) => t.id)).toEqual(['b', 'a']);
  });

  it('caps the list, dropping the oldest', () => {
    let list: ToastItem[] = [];
    for (let i = 0; i < 12; i += 1) list = nextToastItems(list, item(`e-${i}`, { title: `Error ${i}` }));
    expect(list).toHaveLength(TOAST_MAX_VISIBLE);
    expect(list[list.length - 1].id).toBe('e-11');
  });

  it('stacks repeated toasts that go away by themselves', () => {
    const a = item('a', { variant: 'success', sticky: false });
    expect(nextToastItems([a], item('b', { variant: 'success', sticky: false }))).toHaveLength(2);
  });

  it('copies the title and the description', () => {
    expect(toastCopyText({ title: 'T', description: 'D' })).toBe('T\nD');
    expect(toastCopyText({ title: 'T' })).toBe('T');
  });
});
