// Lightweight reactive theme manager (default modern dark, supports light mode toggle).

export type ThemeMode = 'dark' | 'light';

export const THEME_STORAGE_KEY = 'uniodeck.theme';

function getStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && typeof window.localStorage?.getItem === 'function') {
      return window.localStorage;
    }
  } catch {
    // Ignore restricted storage environments.
  }
  return null;
}

function readStoredTheme(): ThemeMode {
  try {
    const raw = getStorage()?.getItem(THEME_STORAGE_KEY);
    if (raw === 'light' || raw === 'dark') {
      return raw;
    }
  } catch {
    // Ignore restricted storage environments.
  }
  return 'dark';
}

let currentTheme: ThemeMode = readStoredTheme();
const listeners = new Set<(theme: ThemeMode) => void>();

function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset['theme'] = theme;
  }
}

export function getTheme(): ThemeMode {
  return currentTheme;
}

export function setTheme(next: ThemeMode): void {
  const normalized: ThemeMode = next === 'light' ? 'light' : 'dark';
  const changed = normalized !== currentTheme;
  currentTheme = normalized;
  try {
    getStorage()?.setItem(THEME_STORAGE_KEY, normalized);
  } catch {
    // Ignore storage write errors.
  }
  applyThemeToDocument(normalized);
  if (changed) {
    for (const listener of Array.from(listeners)) {
      listener(normalized);
    }
  }
}

export function toggleTheme(): ThemeMode {
  const next: ThemeMode = currentTheme === 'dark' ? 'light' : 'dark';
  setTheme(next);
  return next;
}

export function onThemeChange(listener: (theme: ThemeMode) => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function initTheme(): ThemeMode {
  currentTheme = readStoredTheme();
  applyThemeToDocument(currentTheme);
  return currentTheme;
}
