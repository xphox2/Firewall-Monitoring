/**
 * Unicode bidi controls in untrusted names.
 *
 * The embedding/override/isolate controls (U+202A–202E, U+2066–2069) and the
 * LRM/RLM/ALM marks (U+200E, U+200F, U+061C) are not markup, so React's
 * escaping lets them through. Inside an SVG `<text>` or a canvas label they
 * visually reorder the name an operator reads — a "Trojan Source"-style
 * spoof of which firewall a connection belongs to. A device, site or tunnel
 * name never needs them, so they are removed before such a name is drawn.
 */
const BIDI_CONTROLS = /[؜‎‏‪-‮⁦-⁩]/g;

export function stripBidiControls(value: string | null | undefined): string {
  return value == null ? '' : String(value).replace(BIDI_CONTROLS, '');
}

/**
 * A name for a drawn label: bidi controls stripped FIRST, then cut to `max`
 * characters with an ellipsis — so a stripped control never counts against
 * the length.
 */
export function drawnLabel(value: string | null | undefined, max?: number): string {
  const clean = stripBidiControls(value);
  if (!max || clean.length <= max) return clean;
  return `${clean.slice(0, Math.max(0, max - 1))}…`;
}
