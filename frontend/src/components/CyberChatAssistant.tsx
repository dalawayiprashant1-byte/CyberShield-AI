import React, { useEffect, useRef, useState } from 'react';
import { Bot, RotateCcw, Send, Shield, User as UserIcon } from 'lucide-react';
import { useApp } from '../context/AppContext';
import { apiRequest } from '../services/api';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  mode?: string;
  safetyReminder?: string;
  suggestions?: string[];
}

interface CyberChatAssistantProps {
  scanRef?: string | null;
  title?: string;
  subtitle?: string;
  initialSuggestions?: string[];
  compact?: boolean;
}

const WELCOME_BY_LANG = {
  en: "Hello! I'm CyberShield AI. Say 'Hi', ask for help, or tell me about a suspicious link, message, call, or UPI request.",
  kn: "ನಮಸ್ಕಾರ! ನಾನು CyberShield AI ಸಹಾಯಕ. 'Hi' ಎಂದು ಕಳುಹಿಸಿ, ಸಹಾಯ ಕೇಳಿ, ಅಥವಾ ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್/ಕರೆ/UPI ಬಗ್ಗೆ ವಿವರಿಸಿ.",
  hi: "नमस्ते! मैं CyberShield AI हूँ। 'Hi' लिखें, मदद मांगें, या किसी संदिग्ध लिंक, कॉल, SMS या UPI रिक्वेस्ट के बारे में पूछें।",
};

const DEFAULT_CHIPS = {
  en: ['Hi', 'Need help', 'UPI or bank fraud', 'How to use this website?'],
  kn: ['ನಮಸ್ಕಾರ', 'ಸಹಾಯ ಬೇಕು', 'UPI ವಂಚನೆ', 'ಈ ವೆಬ್‌ಸೈಟ್ ಹೇಗೆ ಬಳಸುವುದು?'],
  hi: ['नमस्ते', 'मदद चाहिए', 'UPI या बैंक फ्रॉड', 'यह वेबसाइट कैसे इस्तेमाल करें?'],
};

export const CyberChatAssistant: React.FC<CyberChatAssistantProps> = ({
  scanRef = null,
  title,
  subtitle,
  initialSuggestions,
  compact = false,
}) => {
  const { language, t, pushToast } = useApp();
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content: scanRef
        ? `Hello! I've reviewed scan ${scanRef}. Ask me anything about why it was flagged or what you should do next.`
        : WELCOME_BY_LANG[language],
      suggestions: initialSuggestions || DEFAULT_CHIPS[language],
    },
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMessages((prev) => {
      if (prev.length === 1 && prev[0].id === 'welcome') {
        return [
          {
            id: 'welcome',
            role: 'assistant',
            content: scanRef
              ? `Hello! I've reviewed scan ${scanRef}. Ask me anything about why it was flagged or what you should do next.`
              : WELCOME_BY_LANG[language],
            suggestions: initialSuggestions || DEFAULT_CHIPS[language],
          },
        ];
      }
      return prev;
    });
  }, [language, scanRef]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, [messages, busy]);

  const sendMessage = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || busy) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: trimmed,
    };

    const historyPayload = messages
      .filter((m) => m.id !== 'welcome')
      .slice(-12)
      .map((m) => ({ role: m.role, content: m.content }));

    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setBusy(true);

    try {
      const resp = await apiRequest<{
        answer: string;
        mode: string;
        provider: string;
        safety_reminder: string;
        suggested_replies?: string[];
      }>('/scans/assistant/ask', {
        method: 'POST',
        body: JSON.stringify({
          scan_ref: scanRef || null,
          question: trimmed,
          language,
          history: historyPayload,
        }),
      });

      const aiMsg: ChatMessage = {
        id: `a-${Date.now()}`,
        role: 'assistant',
        content: resp.answer,
        mode: resp.mode,
        safetyReminder: resp.safety_reminder,
        suggestions: resp.suggested_replies || [],
      };
      setMessages((prev) => [...prev, aiMsg]);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Assistant request failed');
    } finally {
      setBusy(false);
    }
  };

  const resetChat = () => {
    setMessages([
      {
        id: 'welcome',
        role: 'assistant',
        content: scanRef
          ? `Hello! I've reviewed scan ${scanRef}. Ask me anything about why it was flagged or what you should do next.`
          : WELCOME_BY_LANG[language],
        suggestions: initialSuggestions || DEFAULT_CHIPS[language],
      },
    ]);
  };

  return (
    <div className="cyber-card border-cyan-500/35 p-4 sm:p-5 flex flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-400/30 text-cyan-300">
            <Bot className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h4 className="text-sm font-bold text-white sm:text-base">
              {title || t.result.assistantTitle}
            </h4>
            <p className="text-xs text-slate-300">{subtitle || t.result.assistantDesc}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={resetChat}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:border-cyan-400 hover:text-white"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
          New Chat
        </button>
      </div>

      {/* ChatGPT-style scrollable conversation thread */}
      <div
        className={`mt-3 space-y-3 overflow-y-auto pr-1 ${
          compact ? 'max-h-72 min-h-[200px]' : 'max-h-[420px] min-h-[260px]'
        }`}
        aria-live="polite"
      >
        {messages.map((msg) => {
          const isUser = msg.role === 'user';
          return (
            <div key={msg.id} className={`flex flex-col ${isUser ? 'items-end' : 'items-start'}`}>
              <div
                className={`flex max-w-[88%] items-start gap-2.5 ${
                  isUser ? 'flex-row-reverse' : 'flex-row'
                }`}
              >
                <div
                  className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border ${
                    isUser
                      ? 'border-blue-400/40 bg-blue-700 text-white'
                      : 'border-cyan-400/40 bg-slate-900 text-cyan-300'
                  }`}
                >
                  {isUser ? (
                    <UserIcon className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Bot className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </div>
                <div
                  className={`rounded-2xl px-3.5 py-2.5 text-sm leading-relaxed whitespace-pre-line ${
                    isUser
                      ? 'bg-blue-700 text-white rounded-tr-sm'
                      : 'border border-slate-700/80 bg-slate-900/90 text-slate-100 rounded-tl-sm'
                  }`}
                >
                  {msg.content}
                  {msg.mode && (
                    <div className="mt-1.5 flex items-center gap-1.5 border-t border-slate-800 pt-1 text-[11px] text-slate-400">
                      <Shield className="h-3 w-3 text-cyan-400" aria-hidden="true" />
                      <span>
                        {msg.mode === 'live_ai' ? t.result.liveModeLabel : t.result.localModeLabel}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              {!isUser && msg.suggestions && msg.suggestions.length > 0 && (
                <div className="mt-2 ml-9 flex flex-wrap gap-1.5">
                  {msg.suggestions.map((chip) => (
                    <button
                      key={chip}
                      type="button"
                      disabled={busy}
                      onClick={() => void sendMessage(chip)}
                      className="rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-cyan-200 hover:border-cyan-400 hover:bg-slate-800 transition disabled:opacity-50"
                    >
                      {chip}
                    </button>
                  ))}
                </div>
              )}
            </div>
          );
        })}

        {busy && (
          <div className="flex items-center gap-2 text-xs text-cyan-300 pl-9">
            <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-cyan-400" />
            {t.result.thinking}
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Chat input bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendMessage(input);
        }}
        className="mt-3 flex gap-2 border-t border-slate-800 pt-3"
      >
        <input
          type="text"
          aria-label={title || t.result.assistantTitle}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Message CyberShield AI (e.g. Hi, Need help, Is this UPI safe?)..."
          className="cyber-input flex-1"
        />
        <button type="submit" disabled={busy || !input.trim()} className="btn-primary">
          <Send className="h-4 w-4" aria-hidden="true" />
          <span className="hidden sm:inline">{t.result.askBtn}</span>
        </button>
      </form>
    </div>
  );
};
