import React, { createContext, useContext, useEffect, useState } from 'react';
import { TRANSLATIONS, type LanguageCode, type TranslationBundle } from '../i18n/translations';
import {
  apiRequest,
  clearStoredTokens,
  getStoredTokens,
  setStoredTokens,
} from '../services/api';
import type { ScanResult, UserProfile } from '../types/api';

interface ToastMessage {
  id: string;
  kind: 'success' | 'warning' | 'error' | 'info';
  text: string;
}

interface AppContextValue {
  language: LanguageCode;
  setLanguage: (lang: LanguageCode) => void;
  t: TranslationBundle;
  user: UserProfile | null;
  authLoading: boolean;
  setUser: (u: UserProfile | null) => void;
  loginWithTokens: (access: string, refresh: string, user: UserProfile) => void;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  lastScan: ScanResult | null;
  setLastScan: (scan: ScanResult | null) => void;
  toasts: ToastMessage[];
  pushToast: (kind: ToastMessage['kind'], text: string) => void;
  dismissToast: (id: string) => void;
}

const AppContext = createContext<AppContextValue | undefined>(undefined);

const LANG_KEY = 'cs_language';

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [language, setLangState] = useState<LanguageCode>(() => {
    const saved = localStorage.getItem(LANG_KEY);
    return saved === 'kn' || saved === 'hi' ? saved : 'en';
  });
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authLoading, setAuthLoading] = useState<boolean>(true);
  const [lastScan, setLastScan] = useState<ScanResult | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const setLanguage = (lang: LanguageCode) => {
    setLangState(lang);
    localStorage.setItem(LANG_KEY, lang);
    document.documentElement.lang = lang;
  };

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  const pushToast = (kind: ToastMessage['kind'], text: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev, { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 5000);
  };

  const dismissToast = (id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  };

  const refreshProfile = async () => {
    const { access } = getStoredTokens();
    if (!access) {
      setUser(null);
      setAuthLoading(false);
      return;
    }
    try {
      const profile = await apiRequest<UserProfile>('/auth/me');
      setUser(profile);
    } catch {
      clearStoredTokens();
      setUser(null);
    } finally {
      setAuthLoading(false);
    }
  };

  useEffect(() => {
    void refreshProfile();
  }, []);

  const loginWithTokens = (access: string, refresh: string, profile: UserProfile) => {
    setStoredTokens(access, refresh);
    setUser(profile);
    if (profile.preferred_language === 'kn' || profile.preferred_language === 'hi' || profile.preferred_language === 'en') {
      setLanguage(profile.preferred_language);
    }
  };

  const logout = async () => {
    try {
      if (getStoredTokens().access) {
        await apiRequest('/auth/logout', { method: 'POST' });
      }
    } catch {
      // ignore network errors on logout
    } finally {
      clearStoredTokens();
      setUser(null);
      pushToast('info', TRANSLATIONS[language].common.signedOutToast);
    }
  };

  return (
    <AppContext.Provider
      value={{
        language,
        setLanguage,
        t: TRANSLATIONS[language],
        user,
        authLoading,
        setUser,
        loginWithTokens,
        logout,
        refreshProfile,
        lastScan,
        setLastScan,
        toasts,
        pushToast,
        dismissToast,
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
