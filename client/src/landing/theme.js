/** Time-of-day theme for the landing page: bright morning sky by day, dark evening design at night. */

export const PREFS = ['auto', 'morning', 'evening'];

/** 06:00–17:59 local time is morning; the rest is evening. */
export function themeForHour(hour) {
  return hour >= 6 && hour < 18 ? 'morning' : 'evening';
}

/** The theme to show for a stored preference ('auto' follows the clock). */
export function resolveTheme(pref, date = new Date()) {
  return pref === 'morning' || pref === 'evening' ? pref : themeForHour(date.getHours());
}

export function nextPref(pref) {
  return PREFS[(PREFS.indexOf(pref) + 1) % PREFS.length] ?? 'auto';
}

export function readPref(storage = globalThis.localStorage, search = globalThis.location?.search ?? '') {
  // ?time=morning|evening|auto previews a look without changing the saved choice.
  const fromUrl = new URLSearchParams(search).get('time');
  if (PREFS.includes(fromUrl)) return fromUrl;
  try {
    const v = storage?.getItem('warden-landing-theme');
    return PREFS.includes(v) ? v : 'auto';
  } catch {
    return 'auto';
  }
}

export function writePref(pref, storage = globalThis.localStorage) {
  try {
    storage?.setItem('warden-landing-theme', pref);
  } catch {
    // private mode or blocked storage: the choice lasts for this visit only
  }
}
