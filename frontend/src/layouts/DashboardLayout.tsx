import React, { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Bell,
  BookOpen,
  Bot,
  Building2,
  CreditCard,
  FileDown,
  FileText,
  Flag,
  Globe,
  History,
  Home,
  Image,
  Info,
  LayoutDashboard,
  Link2,
  Lock,
  LogIn,
  LogOut,
  Menu,
  MessageSquare,
  MessageSquareWarning,
  Phone,
  PhoneCall,
  QrCode,
  ScanSearch,
  Shield,
  UserCheck,
  Video,
  X,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import type { LanguageCode } from '../i18n/translations';
import { CyberChatAssistant } from '../components/CyberChatAssistant';

interface NavGroup {
  label: string;
  items: { to: string; label: string; icon: React.FC<{ className?: string }> }[];
}

export const DashboardLayout: React.FC = () => {
  const { language, setLanguage, t, user, logout, toasts, dismissToast, lastScan } = useApp();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  const hamburgerRef = useRef<HTMLButtonElement | null>(null);
  const drawerCloseRef = useRef<HTMLButtonElement | null>(null);

  const navGroups: NavGroup[] = [
    {
      label: t.groups.core,
      items: [
        { to: '/', label: t.nav.home, icon: Home },
        { to: '/scan', label: t.nav.scanCenter, icon: ScanSearch },
        { to: '/ai-intelligence', label: t.nav.aiIntel, icon: Bot },
        { to: '/live-alerts', label: t.nav.liveAlerts, icon: Bell },
      ],
    },
    {
      label: t.groups.scanners,
      items: [
        { to: '/scan/url', label: t.nav.urlScanner, icon: Link2 },
        { to: '/scan/pdf', label: t.nav.pdfScanner, icon: FileText },
        { to: '/scan/image', label: t.nav.imageScanner, icon: Image },
        { to: '/scan/video', label: t.nav.videoScanner, icon: Video },
        { to: '/scan/phone', label: t.nav.phoneChecker, icon: Phone },
        { to: '/scan/message', label: t.nav.messageAnalyzer, icon: MessageSquareWarning },
        { to: '/scan/qr', label: t.nav.qrScanner, icon: QrCode },
        { to: '/scan/upi', label: t.nav.upiAssistant, icon: CreditCard },
      ],
    },
    {
      label: t.groups.safety,
      items: [
        { to: '/emergency', label: t.nav.emergency, icon: AlertTriangle },
        { to: '/directory', label: t.nav.directory, icon: Building2 },
        { to: '/academy', label: t.nav.academy, icon: BookOpen },
        { to: '/community', label: t.nav.community, icon: Flag },
      ],
    },
    {
      label: t.groups.account,
      items: [
        { to: '/history', label: t.nav.history, icon: History },
        { to: '/reports', label: t.nav.reports, icon: FileDown },
        { to: '/profile', label: t.nav.profile, icon: UserCheck },
        ...(user?.role === 'admin'
          ? [{ to: '/admin', label: t.nav.admin, icon: LayoutDashboard }]
          : []),
      ],
    },
    {
      label: t.groups.info,
      items: [
        { to: '/about', label: t.nav.about, icon: Info },
        { to: '/contact', label: t.nav.contact, icon: MessageSquare },
      ],
    },
  ];

  // Dynamic accessible page title on navigation or language change
  useEffect(() => {
    const allItems = navGroups.flatMap((g) => g.items);
    const active = allItems.find((i) => i.to === location.pathname);
    document.title = active ? `${active.label} — CyberShield AI` : 'CyberShield AI';
  }, [location.pathname, language]);

  // Accessible mobile drawer keyboard/focus/scroll management
  useEffect(() => {
    if (!mobileOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const focusTimer = window.setTimeout(() => {
      drawerCloseRef.current?.focus();
    }, 0);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setMobileOpen(false);
        hamburgerRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
    };
  }, [mobileOpen]);

  const closeDrawer = () => {
    setMobileOpen(false);
    hamburgerRef.current?.focus();
  };

  const renderNavContent = (onNavigate?: () => void, isDrawer = false) => (
    <div className="flex h-full flex-col">
      <div className={`flex items-center gap-2.5 border-b border-slate-800/90 px-4 py-4 ${isDrawer ? 'pr-14' : ''}`}>
        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-blue-600 to-cyan-600 shadow-lg shadow-cyan-900/30">
          <Shield className="h-5 w-5 text-white" />
        </div>
        <div className="min-w-0">
          <div className="text-sm font-bold tracking-tight text-white">CyberShield AI</div>
          <div className="truncate text-[11px] font-semibold tracking-wide text-cyan-300">
            {t.tagline}
          </div>
        </div>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4" aria-label="Primary Navigation">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-2.5 pb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/' || item.to === '/scan'}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition focus:outline-none focus:ring-2 focus:ring-cyan-400 ${
                        isActive
                          ? 'bg-cyan-500/15 font-semibold text-cyan-200 border border-cyan-500/40'
                          : 'text-slate-200 hover:bg-slate-800/70 hover:text-white border border-transparent'
                      }`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-800 p-3">
        <a
          href="tel:1930"
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-red-700/30 border border-red-400/50 px-3 py-2.5 text-xs font-bold text-red-100 hover:bg-red-700/45 transition"
        >
          <PhoneCall className="h-4 w-4" />
          {t.emergency.call1930}
        </a>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#070B14] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/90 bg-[#0A101E] lg:block sticky top-0 h-screen">
        {renderNavContent()}
      </aside>

      {/* Accessible Mobile Drawer */}
      {mobileOpen && (
        <div
          id="mobile-nav-drawer"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
          className="fixed inset-0 z-50 flex lg:hidden"
        >
          <div
            aria-hidden="true"
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            onClick={closeDrawer}
          />
          <aside className="relative z-10 w-72 bg-[#0A101E] border-r border-slate-800 h-full">
            <button
              ref={drawerCloseRef}
              type="button"
              onClick={closeDrawer}
              aria-label="Close navigation menu"
              className="absolute right-2 top-2 flex h-11 w-11 items-center justify-center rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white focus:outline-none focus:ring-2 focus:ring-cyan-400"
            >
              <X className="h-5 w-5" />
            </button>
            {renderNavContent(() => setMobileOpen(false), true)}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070B14]/95 backdrop-blur-md">
          <div className="flex flex-wrap items-center justify-between gap-2.5 px-4 py-3 sm:px-6">
            <div className="flex items-center gap-3">
              <button
                ref={hamburgerRef}
                type="button"
                onClick={() => setMobileOpen(true)}
                aria-label="Open navigation menu"
                aria-expanded={mobileOpen}
                aria-controls="mobile-nav-drawer"
                className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-cyan-400 lg:hidden"
              >
                <Menu className="h-5 w-5" />
              </button>
              <span className="hidden text-xs font-semibold tracking-wider text-cyan-300 md:inline">
                {t.tagline}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1.5">
                <Globe className="h-3.5 w-3.5 text-cyan-300" aria-hidden="true" />
                <select
                  aria-label={t.common.language}
                  value={language}
                  onChange={(e) => setLanguage(e.target.value as LanguageCode)}
                  className="bg-transparent text-xs font-medium text-slate-100 focus:outline-none"
                >
                  <option value="en" className="bg-slate-900">English</option>
                  <option value="kn" className="bg-slate-900">ಕನ್ನಡ (Kannada)</option>
                  <option value="hi" className="bg-slate-900">हिन्दी (Hindi)</option>
                </select>
              </div>

              <a
                href="tel:1930"
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-300/40 bg-red-700 px-3 py-1.5 text-xs font-bold text-white hover:bg-red-600 transition"
              >
                <PhoneCall className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t.emergency.short1930}</span>
              </a>

              {user ? (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => navigate('/profile')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-cyan-400"
                  >
                    <Lock className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    <span className="max-w-[110px] truncate">{user.full_name}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void logout()}
                    aria-label={t.common.signOut}
                    title={t.common.signOut}
                    className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 hover:text-white focus:outline-none focus:ring-2 focus:ring-cyan-400"
                  >
                    <LogOut className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => navigate('/profile')}
                  className="btn-primary py-1.5 px-3 text-xs"
                >
                  <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                  {t.common.signIn}
                </button>
              )}
            </div>
          </div>
        </header>

        {/* Accessible Toast Stack */}
        {toasts.length > 0 && (
          <div
            aria-live="polite"
            role="status"
            className="fixed bottom-20 right-4 z-50 flex max-w-sm flex-col gap-2"
          >
            {toasts.map((toast) => (
              <div
                key={toast.id}
                role={toast.kind === 'error' ? 'alert' : 'status'}
                className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs font-medium shadow-xl ${
                  toast.kind === 'error'
                    ? 'border-red-500/60 bg-red-950/95 text-red-100'
                    : toast.kind === 'warning'
                    ? 'border-amber-500/60 bg-amber-950/95 text-amber-100'
                    : toast.kind === 'success'
                    ? 'border-emerald-500/60 bg-emerald-950/95 text-emerald-100'
                    : 'border-cyan-500/50 bg-slate-900/95 text-slate-100'
                }`}
              >
                <span>{toast.text}</span>
                <button
                  type="button"
                  aria-label="Dismiss notification"
                  onClick={() => dismissToast(toast.id)}
                  className="rounded p-1 text-slate-300 hover:bg-white/10 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}

        {/* Floating ChatGPT-style CyberShield AI Widget */}
        <div className="fixed bottom-4 right-4 z-40">
          {chatOpen ? (
            <div
              role="dialog"
              aria-label="CyberShield AI Assistant Chat"
              className="w-[calc(100vw-2rem)] max-w-md shadow-2xl"
            >
              <div className="mb-1.5 flex justify-end">
                <button
                  type="button"
                  onClick={() => setChatOpen(false)}
                  aria-label="Close AI chat assistant"
                  className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs font-semibold text-slate-200 hover:border-cyan-400 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" /> Close Chat
                </button>
              </div>
              <CyberChatAssistant
                scanRef={lastScan?.saved_by_user ? lastScan.scan_ref : null}
                title="CyberShield AI Chat"
                subtitle="Ask anything in English, ಕನ್ನಡ, or हिन्दी"
                compact
              />
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setChatOpen(true)}
              aria-label="Open CyberShield AI Chat Assistant"
              className="btn-primary rounded-full px-4 py-3 shadow-xl shadow-cyan-950/60"
            >
              <Bot className="h-5 w-5" aria-hidden="true" />
              <span>Ask CyberShield AI</span>
            </button>
          )}
        </div>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>

        <footer className="border-t border-slate-800/80 bg-[#050810] px-4 py-5 text-xs text-slate-300 sm:px-6">
          <div className="mx-auto flex max-w-7xl flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <span>
              CyberShield AI • <strong className="text-white">{t.tagline}</strong>
            </span>
            <div className="flex flex-wrap gap-4">
              <NavLink to="/about" className="hover:text-cyan-300">
                {t.common.privacyTerms}
              </NavLink>
              <NavLink to="/emergency" className="hover:text-cyan-300">
                {t.nav.emergency} (1930 / 112)
              </NavLink>
              <NavLink to="/contact" className="hover:text-cyan-300">
                {t.nav.contact}
              </NavLink>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
};
