export type ScanType = 'url' | 'pdf' | 'image' | 'video' | 'phone' | 'message' | 'qr' | 'upi';

export type RiskCategory = 'LOW_RISK' | 'CAUTION' | 'MEDIUM_RISK' | 'HIGH_RISK' | 'CRITICAL_RISK';

export interface ThreatIndicator {
  id: string;
  dedup_key: string;
  correlation_group: string;
  title: string;
  description: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  confidence: number;
  source_reliability: number;
  freshness_factor: number;
  engine: string;
  evidence: string;
}

export interface EngineReport {
  engine_id: string;
  engine_name: string;
  status: 'completed' | 'unavailable' | 'skipped' | 'error';
  source: string;
  checked_at: string;
  confidence: number;
  findings_count: number;
  raw_summary: string;
  error_reason?: string | null;
  metadata?: Record<string, unknown>;
}

export interface SolutionGuidance {
  what_happened: string;
  why_suspicious: string;
  what_to_avoid: string[];
  immediate_actions: string[];
  whom_to_contact: string[];
  where_to_report: string[];
}

export interface AIAnalysis {
  provider: string;
  mode: 'live_ai' | 'local_deterministic_fallback';
  scam_category: string;
  confidence: number;
  manipulation_tactics: string[];
  summary_en: string;
  summary_kn: string;
  summary_hi: string;
  error_reason?: string | null;
}

export interface ScanResult {
  id: string;
  scan_ref: string;
  scan_type: ScanType;
  title: string;
  input_summary: string;
  risk_score: number;
  risk_category: RiskCategory;
  risk_color: 'green' | 'yellow_green' | 'orange' | 'red' | 'dark_red';
  risk_label: string;
  confidence_level: 'Low' | 'Medium' | 'High';
  scam_category: string;
  summary_en: string;
  summary_kn: string;
  summary_hi: string;
  indicators: ThreatIndicator[];
  engines: EngineReport[];
  sources_checked: string[];
  sources_unavailable: string[];
  recommendations: {
    en: SolutionGuidance;
    kn: SolutionGuidance;
    hi: SolutionGuidance;
  };
  ai_analysis: AIAnalysis;
  uncertainty_notice: string;
  disclaimer: string;
  external_intel_used: boolean;
  saved_by_user: boolean;
  created_at: string;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  role: 'user' | 'moderator' | 'admin';
  preferred_language: 'en' | 'kn' | 'hi';
  is_active: boolean;
  is_verified: boolean;
  save_scan_history: boolean;
  allow_external_intel: boolean;
  created_at: string;
}

export interface ThreatAlert {
  id: string;
  title: string;
  category: string;
  severity: string;
  summary: string;
  safety_recommendation: string;
  source_name: string;
  source_url: string;
  is_official: boolean;
  published_at: string;
  fetched_at: string;
}

export interface VerifiedContact {
  id: string;
  name: string;
  institution_type: string;
  is_official_government: boolean;
  phone_number?: string | null;
  toll_free_number?: string | null;
  official_website: string;
  reporting_portal?: string | null;
  state?: string | null;
  city?: string | null;
  services_description: string;
  source_url: string;
  verified_at: string;
}

export interface CommunityReport {
  id: string;
  report_type: string;
  category: string;
  masked_target: string;
  description: string;
  status: string;
  is_verified_badge: boolean;
  verification_label: string;
  report_count: number;
  is_anonymous: boolean;
  moderator_notes?: string | null;
  created_at: string;
}

export interface AcademyTopic {
  id: string;
  title: string;
  title_kn: string;
  title_hi: string;
  risk_level: string;
  what_is_it: string;
  how_it_happens: string;
  safe_example: string;
  warning_signs: string[];
  what_not_to_do: string[];
  how_to_protect: string[];
  after_victim: string[];
}

export interface QuizQuestion {
  id: string;
  question: string;
  options: string[];
}
