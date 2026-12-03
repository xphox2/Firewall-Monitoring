/**
 * The per-detector on/off settings (`detect_*_enabled`) are THREE-state on
 * the server: "1" forces the detector on, "0" forces it off, and blank keeps
 * whatever the environment (`DETECT_*`) or the built-in default says - the
 * poller's applyEnabledFlag treats anything but "0"/"1" as "not set", and the
 * settings save accepts exactly "0", "1" or "". A checkbox only has two
 * states, so once toggled it could never go back to "not set"; the classic
 * console used a free 1/0 text box that could be cleared. The V2 control is a
 * three-way choice instead.
 */

export type DetectorToggleState = 'default' | 'on' | 'off';

/** The stored value (as the settings list returns it) as a choice. */
export function detectorToggleState(stored: string | null | undefined): DetectorToggleState {
  const v = (stored ?? '').trim();
  if (v === '1') return 'on';
  if (v === '0') return 'off';
  return 'default';
}

/** The value a choice saves: blank clears the override. */
export function detectorToggleValue(state: DetectorToggleState): '' | '1' | '0' {
  if (state === 'on') return '1';
  if (state === 'off') return '0';
  return '';
}

/**
 * The options, with the default's label naming what it falls back to. The
 * environment value is not visible to the console, so it is named, not shown.
 */
export function detectorToggleOptions(
  builtInDefault: string,
): { value: DetectorToggleState; label: string }[] {
  const builtIn = builtInDefault === '0' ? 'off' : 'on';
  return [
    { value: 'default', label: `Default (${builtIn}, or the DETECT_* environment value)` },
    { value: 'on', label: 'On' },
    { value: 'off', label: 'Off' },
  ];
}
