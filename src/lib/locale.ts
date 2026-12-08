export type AppLocale = 'zh-TW' | 'zh-CN';

export const DEFAULT_LOCALE: AppLocale = 'zh-TW';
export const LOCALE_STORAGE_KEY = 'decotv_locale';
export const LOCALE_COOKIE_KEY = 'decotv_locale';

function isAppLocale(value?: string | null): value is AppLocale {
  return value === 'zh-TW' || value === 'zh-CN';
}

export function normalizeLocale(value?: string | null): AppLocale {
  return value === 'zh-CN' ? 'zh-CN' : DEFAULT_LOCALE;
}

function readCookieLocale(): string | null {
  if (typeof document === 'undefined') {
    return null;
  }

  const prefix = `${LOCALE_COOKIE_KEY}=`;
  const parts = document.cookie ? document.cookie.split(';') : [];
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }

  return null;
}

export function getSavedClientLocale(
  fallback: AppLocale = DEFAULT_LOCALE,
): AppLocale {
  if (typeof window === 'undefined') {
    return fallback;
  }

  try {
    const stored = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (isAppLocale(stored)) {
      return stored;
    }
  } catch {
    // Ignore storage access errors in restricted browsing contexts.
  }

  const cookieLocale = readCookieLocale();
  if (isAppLocale(cookieLocale)) {
    return cookieLocale;
  }

  return fallback;
}

export function persistClientLocale(locale: AppLocale): void {
  if (typeof window === 'undefined') {
    return;
  }

  try {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage access errors in restricted browsing contexts.
  }

  if (typeof document !== 'undefined') {
    document.cookie = `${LOCALE_COOKIE_KEY}=${encodeURIComponent(locale)}; path=/; max-age=31536000; samesite=lax`;
  }
}
