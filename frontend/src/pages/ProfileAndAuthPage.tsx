import React, { useEffect, useId, useState } from 'react';
import { CheckCircle2, Eye, EyeOff, KeyRound, Lock, MailCheck, UserCheck } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { apiRequest } from '../services/api';
import type { UserProfile } from '../types/api';

interface AuthResponsePayload {
  access_token: string;
  refresh_token: string;
  user: UserProfile;
  verification_token_preview?: string | null;
}

interface SessionItem {
  id: string;
  ip_address: string;
  user_agent: string;
  revoked: boolean;
  created_at: string;
}

export const ProfileAndAuthPage: React.FC = () => {
  const { user, language, loginWithTokens, logout, refreshProfile, pushToast, setLanguage, t } = useApp();
  const uid = useId();
  const [authTab, setAuthTab] = useState<'login' | 'register' | 'reset'>('login');

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fullName, setFullName] = useState('');
  const [verifyToken, setVerifyToken] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [tokenPreviewHint, setTokenPreviewHint] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [prefName, setPrefName] = useState(user?.full_name || '');
  const [prefLang, setPrefLang] = useState<'en' | 'kn' | 'hi'>(user?.preferred_language || 'en');
  const [saveHist, setSaveHist] = useState(user?.save_scan_history ?? true);
  const [allowExt, setAllowExt] = useState(user?.allow_external_intel ?? false);
  const [sessions, setSessions] = useState<SessionItem[]>([]);

  useEffect(() => {
    if (user) {
      setPrefName(user.full_name);
      setPrefLang(user.preferred_language);
      setSaveHist(user.save_scan_history);
      setAllowExt(user.allow_external_intel);
      void apiRequest<SessionItem[]>('/auth/sessions')
        .then(setSessions)
        .catch(() => setSessions([]));
    }
  }, [user]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<AuthResponsePayload>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      loginWithTokens(res.access_token, res.refresh_token, res.user);
      pushToast('success', `Welcome back, ${res.user.full_name}.`);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<AuthResponsePayload>('/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          email,
          full_name: fullName,
          password,
          preferred_language: language,
        }),
      });
      loginWithTokens(res.access_token, res.refresh_token, res.user);
      if (res.verification_token_preview) {
        setTokenPreviewHint(res.verification_token_preview);
        setVerifyToken(res.verification_token_preview);
      }
      pushToast('success', 'Account created securely. Please verify your email.');
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyEmail = async () => {
    if (!verifyToken.trim()) return;
    setBusy(true);
    try {
      await apiRequest('/auth/verify-email', {
        method: 'POST',
        body: JSON.stringify({ token: verifyToken.trim() }),
      });
      await refreshProfile();
      setTokenPreviewHint(null);
      pushToast('success', 'Email verified successfully.');
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRequestReset = async () => {
    if (!email.trim()) return;
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string; reset_token_preview?: string }>(
        '/auth/password-reset/request',
        { method: 'POST', body: JSON.stringify({ email }) }
      );
      if (res.reset_token_preview) {
        setResetToken(res.reset_token_preview);
        setTokenPreviewHint(res.reset_token_preview);
      }
      pushToast('info', res.message);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Reset request failed');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest('/auth/password-reset/confirm', {
        method: 'POST',
        body: JSON.stringify({ token: resetToken.trim(), new_password: newPassword }),
      });
      pushToast('success', 'Password updated. You can now sign in with your new password.');
      setAuthTab('login');
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Reset failed');
    } finally {
      setBusy(false);
    }
  };

  const handleSavePreferences = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest<UserProfile>('/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({
          full_name: prefName,
          preferred_language: prefLang,
          save_scan_history: saveHist,
          allow_external_intel: allowExt,
        }),
      });
      setLanguage(prefLang);
      await refreshProfile();
      pushToast('success', 'Privacy and profile preferences saved.');
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Update failed');
    } finally {
      setBusy(false);
    }
  };

  const passwordHasUpper = /[A-Z]/.test(password);
  const passwordHasLower = /[a-z]/.test(password);
  const passwordHasDigit = /\d/.test(password);
  const passwordHasLen = password.length >= 8;

  if (!user) {
    return (
      <div className="mx-auto max-w-lg space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.common.signIn}</h1>
          <p className="mt-1 text-sm text-slate-300">
            Guests can scan freely. Sign in or create an account to retain scan history and manage privacy settings across devices.
          </p>
        </div>

        <div className="cyber-card p-6 space-y-5">
          <div className="flex gap-2 border-b border-slate-800 pb-3" role="tablist" aria-label="Account options">
            {(['login', 'register', 'reset'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={authTab === tab}
                onClick={() => setAuthTab(tab)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize ${
                  authTab === tab
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {tab === 'reset' ? 'Reset Password' : tab}
              </button>
            ))}
          </div>

          {authTab === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label htmlFor={`${uid}-login-email`} className="mb-1 block text-xs text-slate-200">
                  Email Address
                </label>
                <input
                  id={`${uid}-login-email`}
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="cyber-input"
                />
              </div>
              <div>
                <label htmlFor={`${uid}-login-pass`} className="mb-1 block text-xs text-slate-200">
                  Password
                </label>
                <div className="relative">
                  <input
                    id={`${uid}-login-pass`}
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="cyber-input pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((p) => !p)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-2.5 text-slate-400 hover:text-white"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <button type="submit" disabled={busy} className="btn-primary w-full">
                {busy ? 'Signing in...' : 'Sign In'}
              </button>
            </form>
          )}

          {authTab === 'register' && (
            <form onSubmit={handleRegister} className="space-y-4">
              <div>
                <label htmlFor={`${uid}-reg-name`} className="mb-1 block text-xs text-slate-200">
                  Full Name
                </label>
                <input
                  id={`${uid}-reg-name`}
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="cyber-input"
                />
              </div>
              <div>
                <label htmlFor={`${uid}-reg-email`} className="mb-1 block text-xs text-slate-200">
                  Email Address
                </label>
                <input
                  id={`${uid}-reg-email`}
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="cyber-input"
                />
              </div>
              <div>
                <label htmlFor={`${uid}-reg-pass`} className="mb-1 block text-xs text-slate-200">
                  Create Password
                </label>
                <div className="relative">
                  <input
                    id={`${uid}-reg-pass`}
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="cyber-input pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((p) => !p)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-2.5 text-slate-400 hover:text-white"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <div className="mt-2 grid grid-cols-2 gap-1 text-xs">
                  <span className={passwordHasLen ? 'text-emerald-300' : 'text-slate-400'}>
                    • At least 8 characters
                  </span>
                  <span className={passwordHasUpper ? 'text-emerald-300' : 'text-slate-400'}>
                    • One uppercase letter
                  </span>
                  <span className={passwordHasLower ? 'text-emerald-300' : 'text-slate-400'}>
                    • One lowercase letter
                  </span>
                  <span className={passwordHasDigit ? 'text-emerald-300' : 'text-slate-400'}>
                    • One number
                  </span>
                </div>
              </div>
              <button type="submit" disabled={busy} className="btn-primary w-full">
                {busy ? 'Creating Account...' : 'Create Account'}
              </button>
            </form>
          )}

          {authTab === 'reset' && (
            <div className="space-y-4">
              <div>
                <label htmlFor={`${uid}-reset-email`} className="mb-1 block text-xs text-slate-200">
                  Registered Email
                </label>
                <div className="flex gap-2">
                  <input
                    id={`${uid}-reset-email`}
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="cyber-input flex-1"
                  />
                  <button
                    type="button"
                    onClick={() => void handleRequestReset()}
                    disabled={busy || !email}
                    className="btn-secondary text-xs"
                  >
                    Send Code
                  </button>
                </div>
              </div>
              {tokenPreviewHint && (
                <div className="rounded bg-slate-900 p-2.5 font-mono text-xs text-cyan-200">
                  Verification code (local mode): {tokenPreviewHint}
                </div>
              )}
              <form onSubmit={handleConfirmReset} className="space-y-3 border-t border-slate-800 pt-3">
                <input
                  type="text"
                  aria-label="Password reset code"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="Paste reset code"
                  className="cyber-input font-mono text-xs"
                />
                <input
                  type="password"
                  aria-label="New strong password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New strong password"
                  className="cyber-input"
                />
                <button type="submit" disabled={busy} className="btn-primary w-full">
                  Update Password
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.profile}</h1>
          <p className="mt-1 text-sm text-slate-300">
            Signed in as <strong>{user.email}</strong> (Role: {user.role.toUpperCase()})
          </p>
        </div>
        <button type="button" onClick={() => void logout()} className="btn-secondary text-xs">
          {t.common.signOut}
        </button>
      </div>

      {!user.is_verified && (
        <div className="cyber-card border-amber-500/40 bg-amber-950/25 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-amber-200">
            <MailCheck className="h-4 w-4" aria-hidden="true" />
            Email Verification Pending
          </div>
          {tokenPreviewHint && (
            <div className="font-mono text-xs text-cyan-200">
              Verification code (local mode): {tokenPreviewHint}
            </div>
          )}
          <div className="flex gap-2">
            <input
              type="text"
              aria-label="Email verification code"
              value={verifyToken}
              onChange={(e) => setVerifyToken(e.target.value)}
              placeholder="Paste email verification code"
              className="cyber-input flex-1 font-mono text-xs"
            />
            <button type="button" onClick={() => void handleVerifyEmail()} className="btn-primary text-xs">
              Verify Email
            </button>
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={handleSavePreferences} className="cyber-card p-5 sm:p-6 space-y-4">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <UserCheck className="h-4 w-4 text-cyan-300" aria-hidden="true" />
            Privacy & Language Controls
          </h2>
          <div>
            <label htmlFor={`${uid}-pref-name`} className="mb-1 block text-xs text-slate-200">
              Full Name
            </label>
            <input
              id={`${uid}-pref-name`}
              type="text"
              value={prefName}
              onChange={(e) => setPrefName(e.target.value)}
              className="cyber-input"
            />
          </div>
          <div>
            <label htmlFor={`${uid}-pref-lang`} className="mb-1 block text-xs text-slate-200">
              Preferred Language
            </label>
            <select
              id={`${uid}-pref-lang`}
              value={prefLang}
              onChange={(e) => setPrefLang(e.target.value as typeof prefLang)}
              className="cyber-input"
            >
              <option value="en">English</option>
              <option value="kn">ಕನ್ನಡ (Kannada)</option>
              <option value="hi">हिन्दी (Hindi)</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={saveHist}
              onChange={(e) => setSaveHist(e.target.checked)}
            />
            {t.common.saveHistoryLabel}
          </label>
          <label className="flex items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={allowExt}
              onChange={(e) => setAllowExt(e.target.checked)}
            />
            {t.common.externalConsentLabel}
          </label>
          <button type="submit" disabled={busy} className="btn-primary">
            Save Preferences
          </button>
        </form>

        <div className="cyber-card p-5 sm:p-6 space-y-3">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <KeyRound className="h-4 w-4 text-cyan-300" aria-hidden="true" />
            Active & Recent Sign-Ins
          </h2>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {sessions.map((s) => (
              <div
                key={s.id}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs"
              >
                <div className="min-w-0 pr-2">
                  <div className="font-mono text-slate-200">Device IP: {s.ip_address}</div>
                  <div className="truncate text-slate-400">{s.user_agent || 'Web Client'}</div>
                </div>
                {s.revoked ? (
                  <span className="text-slate-400">Signed out</span>
                ) : (
                  <button
                    type="button"
                    onClick={async () => {
                      await apiRequest(`/auth/sessions/${s.id}/revoke`, { method: 'POST' });
                      setSessions((prev) =>
                        prev.map((row) => (row.id === s.id ? { ...row, revoked: true } : row))
                      );
                    }}
                    className="rounded border border-red-400/50 px-2.5 py-1 text-red-200 hover:bg-red-500/20"
                  >
                    Sign out device
                  </button>
                )}
              </div>
            ))}
          </div>
          <div className="flex items-center gap-2 pt-2 text-xs text-emerald-300">
            {user.is_verified ? (
              <>
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> Account verified and encrypted password protection active
              </>
            ) : (
              <>
                <Lock className="h-4 w-4 text-amber-300" aria-hidden="true" /> Verify your email above
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
