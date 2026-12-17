import React, { useEffect, useId, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Award,
  Building2,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Flag,
  MapPin,
  PhoneCall,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { apiRequest } from '../services/api';
import type { AcademyTopic, CommunityReport, QuizQuestion, VerifiedContact } from '../types/api';

export const AcademyPage: React.FC = () => {
  const { t, language, pushToast } = useApp();
  const [searchParams] = useSearchParams();
  const initialTopic = searchParams.get('topic') || 'phishing';
  const [topics, setTopics] = useState<AcademyTopic[]>([]);
  const [quiz, setQuiz] = useState<QuizQuestion[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(initialTopic);
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const [quizResult, setQuizResult] = useState<{
    score: number;
    total: number;
    percentage: number;
    results: { id: string; is_correct: boolean; correct_index: number; explanation: string }[];
  } | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadAcademy = async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await apiRequest<{ topics: AcademyTopic[]; quiz: QuizQuestion[] }>(
        '/academy/topics'
      );
      setTopics(res.topics);
      setQuiz(res.quiz);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load academy content.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAcademy();
  }, []);

  useEffect(() => {
    const paramTopic = searchParams.get('topic');
    if (paramTopic) setExpandedId(paramTopic);
  }, [searchParams]);

  const filteredTopics = topics.filter((topic) =>
    `${topic.title} ${topic.title_kn} ${topic.title_hi} ${topic.what_is_it}`
      .toLowerCase()
      .includes(searchTerm.toLowerCase())
  );

  const submitQuiz = async () => {
    try {
      const res = await apiRequest<typeof quizResult>('/academy/quiz/submit', {
        method: 'POST',
        body: JSON.stringify({ answers }),
      });
      setQuizResult(res);
      pushToast('success', `Quiz scored ${res?.score}/${res?.total} (${res?.percentage}%)`);
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Quiz submission failed');
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.academy}</h1>
          <p className="mt-1 text-sm text-slate-300">
            18 practical, plain-language scam guides for students, families, senior citizens, and businesses.
          </p>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-slate-400" aria-hidden="true" />
          <input
            type="text"
            aria-label="Search scam topics"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search scam topics..."
            className="cyber-input pl-9"
          />
        </div>
      </div>

      {loadError ? (
        <div role="alert" className="cyber-card border-red-500/40 p-6 text-center text-sm text-red-200">
          <p>{loadError}</p>
          <button type="button" onClick={() => void loadAcademy()} className="btn-secondary mt-3 text-xs">
            {t.common.retry}
          </button>
        </div>
      ) : loading ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>
      ) : (
        <div className="space-y-3">
          {filteredTopics.map((topic, idx) => {
            const isOpen = expandedId === topic.id;
            const localizedTitle =
              language === 'kn' ? topic.title_kn : language === 'hi' ? topic.title_hi : topic.title;
            const panelId = `academy-topic-${topic.id}`;
            return (
              <div key={topic.id} className="cyber-card overflow-hidden">
                <button
                  type="button"
                  aria-expanded={isOpen}
                  aria-controls={panelId}
                  onClick={() => setExpandedId(isOpen ? null : topic.id)}
                  className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left hover:bg-slate-800/40 focus:outline-none focus:ring-2 focus:ring-cyan-400 transition"
                >
                  <div className="flex items-center gap-3">
                    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-xs font-bold text-cyan-200">
                      {idx + 1}
                    </span>
                    <div>
                      <div className="text-sm font-bold text-white sm:text-base">{localizedTitle}</div>
                      {language !== 'en' && (
                        <div className="text-xs text-slate-400">{topic.title}</div>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${
                        topic.risk_level === 'Critical'
                          ? 'bg-red-500/20 text-red-200'
                          : topic.risk_level === 'High'
                          ? 'bg-amber-500/20 text-amber-200'
                          : 'bg-cyan-500/20 text-cyan-200'
                      }`}
                    >
                      {topic.risk_level}
                    </span>
                    {isOpen ? (
                      <ChevronUp className="h-4 w-4 text-slate-300" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="h-4 w-4 text-slate-300" aria-hidden="true" />
                    )}
                  </div>
                </button>

                {isOpen && (
                  <div id={panelId} className="border-t border-slate-800 px-5 py-5 space-y-4 text-sm">
                    <div className="grid gap-4 md:grid-cols-2">
                      <div>
                        <h3 className="text-xs font-bold uppercase text-cyan-300">What is it?</h3>
                        <p className="mt-1 text-slate-100">{topic.what_is_it}</p>
                        <h3 className="mt-3 text-xs font-bold uppercase text-cyan-300">
                          How does it happen?
                        </h3>
                        <p className="mt-1 text-slate-200">{topic.how_it_happens}</p>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
                        <h3 className="text-xs font-bold uppercase text-amber-300">
                          Safe Educational Example
                        </h3>
                        <p className="mt-1 font-mono text-xs text-slate-100">{topic.safe_example}</p>
                      </div>
                    </div>

                    <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
                      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
                        <h4 className="text-xs font-bold text-amber-300">Warning Signs</h4>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-200">
                          {topic.warning_signs.map((w) => (
                            <li key={w}>{w}</li>
                          ))}
                        </ul>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
                        <h4 className="text-xs font-bold text-red-300">What NOT To Do</h4>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-200">
                          {topic.what_not_to_do.map((w) => (
                            <li key={w}>{w}</li>
                          ))}
                        </ul>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
                        <h4 className="text-xs font-bold text-emerald-300">How To Protect</h4>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-200">
                          {topic.how_to_protect.map((w) => (
                            <li key={w}>{w}</li>
                          ))}
                        </ul>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3">
                        <h4 className="text-xs font-bold text-cyan-300">If Already Victimized</h4>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-200">
                          {topic.after_victim.map((w) => (
                            <li key={w}>{w}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Interactive Cybersecurity Quiz */}
      <section className="cyber-card border-cyan-500/30 p-5 sm:p-6">
        <h2 className="flex items-center gap-2 text-lg font-bold text-white">
          <Award className="h-5 w-5 text-cyan-300" aria-hidden="true" />
          Interactive Cyber Safety Readiness Quiz
        </h2>
        <div className="mt-4 space-y-5">
          {quiz.map((q, qIdx) => {
            const feedback = quizResult?.results.find((r) => r.id === q.id);
            return (
              <fieldset key={q.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <legend className="text-sm font-semibold text-white">
                  {qIdx + 1}. {q.question}
                </legend>
                <div className="mt-3 grid gap-2 sm:grid-cols-2">
                  {q.options.map((opt, optIdx) => (
                    <label
                      key={opt}
                      className={`flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-xs transition ${
                        answers[q.id] === optIdx
                          ? 'border-cyan-400 bg-cyan-500/15 text-cyan-100'
                          : 'border-slate-700 bg-slate-950/60 text-slate-200 hover:border-slate-500'
                      }`}
                    >
                      <input
                        type="radio"
                        name={q.id}
                        checked={answers[q.id] === optIdx}
                        onChange={() => setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                      />
                      <span>{opt}</span>
                    </label>
                  ))}
                </div>
                {feedback && (
                  <div
                    className={`mt-3 rounded-lg p-2.5 text-xs ${
                      feedback.is_correct
                        ? 'bg-emerald-950/60 text-emerald-200'
                        : 'bg-red-950/60 text-red-200'
                    }`}
                  >
                    <strong>{feedback.is_correct ? 'Correct:' : 'Review:'}</strong>{' '}
                    {feedback.explanation}
                  </div>
                )}
              </fieldset>
            );
          })}
        </div>
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => void submitQuiz()}
            disabled={quiz.length === 0 || Object.keys(answers).length < quiz.length}
            className="btn-primary"
          >
            Check My Score
          </button>
          {quizResult && (
            <div className="text-sm font-bold text-cyan-200">
              Score: {quizResult.score} / {quizResult.total} ({quizResult.percentage}%)
            </div>
          )}
        </div>
      </section>
    </div>
  );
};

export const EmergencyPage: React.FC = () => {
  const { t } = useApp();
  const [geoCoords, setGeoCoords] = useState<{ lat: number; lon: number } | null>(null);
  const [geoStatus, setGeoStatus] = useState<string>('');

  const locatePoliceAssist = () => {
    if (!navigator.geolocation) {
      setGeoStatus('Location services unavailable. Browse our Verified Cyber Police Directory or call 112.');
      return;
    }
    setGeoStatus('Requesting location permission...');
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        setGeoCoords({ lat: pos.coords.latitude, lon: pos.coords.longitude });
        setGeoStatus('Location ready. Open nearby Police Stations on Maps or browse state cyber cells.');
      },
      () => {
        setGeoCoords(null);
        setGeoStatus('Location permission declined. Dial 112 or 1930 anywhere in India.');
      }
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.emergency}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Verified official Indian cybercrime helplines, emergency response numbers, and digital evidence steps.
        </p>
      </div>

      {/* Primary Official Emergency Shortcuts */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        <a
          href="tel:1930"
          className="cyber-card border-red-500/60 bg-red-950/35 p-5 hover:border-red-400 transition"
        >
          <div className="flex items-center justify-between">
            <span className="rounded bg-red-500/20 px-2 py-0.5 text-xs font-bold text-red-200">
              OFFICIAL GOVERNMENT
            </span>
            <PhoneCall className="h-5 w-5 text-red-300" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-white">1930</div>
          <div className="mt-1 text-sm font-semibold text-red-100">{t.emergency.call1930}</div>
          <p className="mt-2 text-xs text-slate-200">
            Call immediately after any unauthorized UPI, card, or bank transfer to freeze funds.
          </p>
        </a>

        <a
          href="tel:112"
          className="cyber-card border-amber-500/50 bg-amber-950/30 p-5 hover:border-amber-400 transition"
        >
          <div className="flex items-center justify-between">
            <span className="rounded bg-amber-500/20 px-2 py-0.5 text-xs font-bold text-amber-200">
              OFFICIAL GOVERNMENT
            </span>
            <PhoneCall className="h-5 w-5 text-amber-300" aria-hidden="true" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-white">112</div>
          <div className="mt-1 text-sm font-semibold text-amber-100">{t.emergency.call112}</div>
          <p className="mt-2 text-xs text-slate-200">
            Immediate police assistance for extortion threats, digital arrest harassment, or physical danger.
          </p>
        </a>

        <a
          href="https://cybercrime.gov.in/"
          target="_blank"
          rel="noopener noreferrer"
          className="cyber-card border-cyan-500/50 p-5 hover:border-cyan-400 transition"
        >
          <div className="flex items-center justify-between">
            <span className="rounded bg-cyan-500/20 px-2 py-0.5 text-xs font-bold text-cyan-200">
              OFFICIAL PORTAL
            </span>
            <ExternalLink className="h-5 w-5 text-cyan-300" aria-hidden="true" />
          </div>
          <div className="mt-3 text-xl font-extrabold text-white">cybercrime.gov.in</div>
          <div className="mt-1 text-sm font-semibold text-cyan-200">{t.emergency.reportPortal}</div>
          <p className="mt-2 text-xs text-slate-200">
            File formal online complaints and upload transaction UTRs and screenshots.
          </p>
        </a>
      </div>

      {/* CERT-In & RBI & Police Assistance */}
      <div className="grid gap-4 md:grid-cols-3">
        <a
          href="https://www.cert-in.org.in/"
          target="_blank"
          rel="noopener noreferrer"
          className="cyber-card p-4 hover:border-cyan-400 transition"
        >
          <div className="text-sm font-bold text-white flex items-center justify-between">
            CERT-In Official Portal <ExternalLink className="h-4 w-4 text-cyan-300" aria-hidden="true" />
          </div>
          <p className="mt-1 text-xs text-slate-200">
            https://www.cert-in.org.in/ — Official incident advisories and vulnerability alerts.
          </p>
        </a>

        <a
          href="https://www.rbi.org.in/"
          target="_blank"
          rel="noopener noreferrer"
          className="cyber-card p-4 hover:border-cyan-400 transition"
        >
          <div className="text-sm font-bold text-white flex items-center justify-between">
            Reserve Bank of India (RBI) <ExternalLink className="h-4 w-4 text-cyan-300" aria-hidden="true" />
          </div>
          <p className="mt-1 text-xs text-slate-200">
            https://www.rbi.org.in/ & Sachet (sachet.rbi.org.in) for unauthorized financial schemes.
          </p>
        </a>

        <div className="cyber-card p-4 space-y-2">
          <div className="text-sm font-bold text-white flex items-center gap-2">
            <MapPin className="h-4 w-4 text-cyan-300" aria-hidden="true" /> Find Police Assistance
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={locatePoliceAssist}
              className="btn-secondary flex-1 text-xs"
            >
              Find Nearby Station
            </button>
            <Link to="/directory?institution_type=cyber_police" className="btn-primary flex-1 text-xs">
              Cyber Police List
            </Link>
          </div>
          {geoStatus && <p className="text-xs text-cyan-200">{geoStatus}</p>}
          {geoCoords && (
            <a
              href={`https://www.openstreetmap.org/search?query=police+station+${geoCoords.lat}%2C${geoCoords.lon}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-300 hover:underline"
            >
              Open Nearby Police Stations Map <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
          )}
        </div>
      </div>

      {/* Preserve Digital Evidence Checklist */}
      <section className="cyber-card p-5 sm:p-6">
        <h2 className="flex items-center gap-2 text-base font-bold text-white">
          <AlertTriangle className="h-5 w-5 text-amber-300" aria-hidden="true" />
          Preserve Digital Evidence Before Calling 1930
        </h2>
        <ul className="mt-3 grid gap-2.5 sm:grid-cols-2 text-xs text-slate-200">
          <li className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
            1. Record the 12-digit UTR / UPI Transaction Reference ID, exact amount, date, and time.
          </li>
          <li className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
            2. Take unedited screenshots of WhatsApp/SMS chats, caller phone numbers, and UPI IDs.
          </li>
          <li className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
            3. Save suspicious URLs, fake PDF notices, or downloaded APK filenames without opening them.
          </li>
          <li className="rounded-lg border border-slate-800 bg-slate-900/60 p-3">
            4. Contact your bank immediately to block cards, freeze internet banking, and obtain a complaint number.
          </li>
        </ul>
      </section>
    </div>
  );
};

export const DirectoryPage: React.FC = () => {
  const { t } = useApp();
  const [searchParams] = useSearchParams();
  const [contacts, setContacts] = useState<VerifiedContact[]>([]);
  const [q, setQ] = useState('');
  const [instType, setInstType] = useState(searchParams.get('institution_type') || '');
  const [stateFilter, setStateFilter] = useState('');
  const [cityFilter, setCityFilter] = useState('');
  const [officialOnly, setOfficialOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadContacts = async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (instType) params.set('institution_type', instType);
      if (stateFilter.trim()) params.set('state', stateFilter.trim());
      if (cityFilter.trim()) params.set('city', cityFilter.trim());
      if (officialOnly) params.set('official_only', 'true');
      const res = await apiRequest<VerifiedContact[]>(`/directory?${params.toString()}`);
      setContacts(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load directory.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadContacts();
  }, [instType, officialOnly]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.directory}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Verified official helplines and portals. Official government bodies are clearly distinguished from private banks.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void loadContacts();
        }}
        className="cyber-card grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-5"
      >
        <input
          type="text"
          aria-label="Search bank, police, or institution"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search bank, police, agency..."
          className="cyber-input"
        />
        <select
          aria-label="Filter by institution type"
          value={instType}
          onChange={(e) => setInstType(e.target.value)}
          className="cyber-input"
        >
          <option value="">All Institution Types</option>
          <option value="government_helpline">Government Helpline</option>
          <option value="cyber_police">Cyber Police</option>
          <option value="bank">Bank</option>
          <option value="regulator">Financial Regulator</option>
          <option value="npci_upi">NPCI / UPI</option>
        </select>
        <input
          type="text"
          aria-label="Filter by state"
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value)}
          placeholder="State (e.g. Karnataka)"
          className="cyber-input"
        />
        <input
          type="text"
          aria-label="Filter by city"
          value={cityFilter}
          onChange={(e) => setCityFilter(e.target.value)}
          placeholder="City (e.g. Bengaluru)"
          className="cyber-input"
        />
        <div className="flex items-center gap-2">
          <button type="submit" className="btn-primary flex-1">
            Search
          </button>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-200 sm:col-span-2">
          <input
            type="checkbox"
            checked={officialOnly}
            onChange={(e) => setOfficialOnly(e.target.checked)}
          />
          Show Official Government & Police Entries Only
        </label>
      </form>

      {error ? (
        <div role="alert" className="cyber-card border-red-500/40 p-6 text-center text-sm text-red-200">
          <p>{error}</p>
          <button type="button" onClick={() => void loadContacts()} className="btn-secondary mt-3 text-xs">
            {t.common.retry}
          </button>
        </div>
      ) : loading ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">{t.common.loading}</div>
      ) : contacts.length === 0 ? (
        <div className="cyber-card p-8 text-center text-sm text-slate-300">
          No verified directory entries matched your search filters.
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {contacts.map((c) => (
            <div key={c.id} className="cyber-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Building2 className="h-4 w-4 text-cyan-300" aria-hidden="true" />
                  <h2 className="text-base font-bold text-white">{c.name}</h2>
                </div>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-bold uppercase ${
                    c.is_official_government
                      ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/40'
                      : 'bg-blue-500/20 text-blue-200 border border-blue-500/40'
                  }`}
                >
                  {c.is_official_government ? 'Official Government' : 'Verified Institution'}
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-200">{c.services_description}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {(c.toll_free_number || c.phone_number) && (
                  <a
                    href={`tel:${(c.phone_number || c.toll_free_number || '').split('/')[0].trim()}`}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600/25 border border-emerald-400/50 px-3 py-1.5 text-xs font-bold text-emerald-100 hover:bg-emerald-600/35"
                  >
                    <PhoneCall className="h-3.5 w-3.5" aria-hidden="true" />
                    {c.toll_free_number || c.phone_number}
                  </a>
                )}
                <a
                  href={c.official_website}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-600 px-3 py-1.5 text-xs text-cyan-200 hover:border-cyan-400"
                >
                  Official Website <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              </div>
              <div className="mt-2 text-xs text-slate-400">
                Location: {c.city || 'National'}, {c.state || 'All India'}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export const CommunityReportingPage: React.FC = () => {
  const { t, pushToast } = useApp();
  const uid = useId();
  const [reports, setReports] = useState<CommunityReport[]>([]);
  const [reportType, setReportType] = useState<'url' | 'phone' | 'message' | 'upi' | 'advertisement'>('url');
  const [category, setCategory] = useState('phishing');
  const [targetValue, setTargetValue] = useState('');
  const [description, setDescription] = useState('');
  const [evidenceNotes, setEvidenceNotes] = useState('');
  const [isAnonymous, setIsAnonymous] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);

  const loadReports = async () => {
    setLoading(true);
    setLoadErr(null);
    try {
      const res = await apiRequest<CommunityReport[]>('/community/reports');
      setReports(res);
    } catch (err) {
      setLoadErr(err instanceof Error ? err.message : 'Unable to load community reports.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadReports();
  }, []);

  const submitReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await apiRequest('/community/reports', {
        method: 'POST',
        body: JSON.stringify({
          report_type: reportType,
          category,
          target_value: targetValue,
          description,
          evidence_notes: evidenceNotes,
          is_anonymous: isAnonymous,
        }),
      });
      setTargetValue('');
      setDescription('');
      setEvidenceNotes('');
      pushToast('success', 'Report submitted safely for moderation.');
      await loadReports();
    } catch (err) {
      pushToast('error', err instanceof Error ? err.message : 'Failed to submit report');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">{t.nav.community}</h1>
        <p className="mt-1 text-sm text-slate-300">
          Submit suspicious links, phone numbers, UPI IDs, or ads. Unverified reports are clearly marked and personal details are masked.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={submitReport} className="cyber-card space-y-4 p-5 sm:p-6">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <Flag className="h-4 w-4 text-cyan-300" aria-hidden="true" />
            Submit Suspicious Activity Report
          </h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor={`${uid}-type`} className="mb-1 block text-xs text-slate-200">
                Report Type
              </label>
              <select
                id={`${uid}-type`}
                value={reportType}
                onChange={(e) => setReportType(e.target.value as typeof reportType)}
                className="cyber-input"
              >
                <option value="url">Suspicious URL / Link</option>
                <option value="phone">Phone Number</option>
                <option value="upi">UPI ID</option>
                <option value="message">Scam Message</option>
                <option value="advertisement">Scam Advertisement</option>
              </select>
            </div>
            <div>
              <label htmlFor={`${uid}-cat`} className="mb-1 block text-xs text-slate-200">
                Scam Category
              </label>
              <select
                id={`${uid}-cat`}
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="cyber-input"
              >
                <option value="phishing">Phishing</option>
                <option value="banking_fraud">Banking / KYC Fraud</option>
                <option value="upi_fraud">UPI / QR Fraud</option>
                <option value="digital_arrest">Digital Arrest</option>
                <option value="fake_job">Fake Job Scam</option>
                <option value="investment_scam">Investment / Loan Scam</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor={`${uid}-target`} className="mb-1 block text-xs text-slate-200">
              Suspicious Link, Number, UPI ID, or Snippet
            </label>
            <input
              id={`${uid}-target`}
              type="text"
              required
              value={targetValue}
              onChange={(e) => setTargetValue(e.target.value)}
              placeholder="Masked publicly until moderator review"
              className="cyber-input"
            />
          </div>

          <div>
            <label htmlFor={`${uid}-desc`} className="mb-1 block text-xs text-slate-200">
              What Happened? (Never enter your PIN or OTP)
            </label>
            <textarea
              id={`${uid}-desc`}
              required
              minLength={10}
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the scam pattern cleanly without sharing private personal info..."
              className="cyber-input"
            />
          </div>

          <div>
            <label htmlFor={`${uid}-ev`} className="mb-1 block text-xs text-slate-200">
              Evidence Notes (optional)
            </label>
            <input
              id={`${uid}-ev`}
              type="text"
              value={evidenceNotes}
              onChange={(e) => setEvidenceNotes(e.target.value)}
              placeholder="Date/time, platform, or reference details"
              className="cyber-input"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={isAnonymous}
              onChange={(e) => setIsAnonymous(e.target.checked)}
            />
            Submit anonymously (recommended)
          </label>

          <button type="submit" disabled={submitting} className="btn-primary w-full">
            {submitting ? 'Submitting...' : 'Submit Report for Moderation'}
          </button>
        </form>

        <div className="cyber-card p-5 sm:p-6">
          <h2 className="flex items-center gap-2 text-base font-bold text-white">
            <ShieldCheck className="h-4 w-4 text-amber-300" aria-hidden="true" />
            Recent Community Reports ({reports.length})
          </h2>
          <p className="mt-1 text-xs text-slate-300">
            Duplicate targets are grouped automatically. Unverified entries are NOT accusations of crime.
          </p>
          <div className="mt-4 space-y-3 max-h-[520px] overflow-y-auto pr-1">
            {loadErr ? (
              <div role="alert" className="rounded-lg border border-red-500/40 p-4 text-xs text-red-200">
                {loadErr}
              </div>
            ) : loading ? (
              <div className="p-6 text-center text-xs text-slate-300">{t.common.loading}</div>
            ) : reports.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-700 p-6 text-center text-xs text-slate-300">
                No community reports yet.
              </div>
            ) : (
              reports.map((r) => (
                <div key={r.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-200">
                      [{r.report_type.toUpperCase()}] {r.masked_target}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-bold ${
                        r.is_verified_badge
                          ? 'bg-emerald-500/20 text-emerald-200'
                          : 'bg-amber-500/20 text-amber-200'
                      }`}
                    >
                      {r.is_verified_badge && <CheckCircle2 className="h-3 w-3" aria-hidden="true" />}
                      {r.verification_label}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-200">{r.description}</p>
                  <div className="mt-2 flex justify-between text-xs text-slate-400">
                    <span>Category: {r.category}</span>
                    <span>Reports: {r.report_count}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
