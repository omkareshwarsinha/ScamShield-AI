export type InputType = 'url' | 'message' | 'email' | 'offer' | 'screenshot';

export interface Finding {
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  detail: string;
  evidence?: string | null;
  scoreImpact: number;
}

export interface ReputationResult {
  source: string;
  query: string;
  status: 'ok' | 'hit' | 'clean' | 'error' | 'timeout' | 'not_configured';
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  details: string;
}

export interface AnalysisReport {
  id?: string;
  createdAt?: string;
  inputType: InputType;
  extractedText?: string | null;
  urls: string[];
  urlReports?: Array<{ url: string; valid: boolean; host: string | null; scheme: string | null }>;
  riskScore: number;
  riskLevel: string;
  riskLevelKey: 'low' | 'moderate' | 'high' | 'critical';
  confidence: number;
  summary: string;
  findings: Finding[];
  recommendations: string[];
  reputationResults: ReputationResult[];
  redirectChain?: Array<{ url: string; status?: number; location?: string | null; error?: string }>;
  meta: {
    engine: string;
    analyzedAt: string;
    durationMs: number;
    modules: string[];
  };
}

export interface HistoryItem {
  id: string;
  createdAt: string;
  inputType: InputType;
  inputText: string;
  inputMeta: any;
  riskScore: number;
  riskLevel: string;
  confidence: number;
  summary: string;
  report: AnalysisReport;
}

export interface Stats {
  total: number;
  highRisk: number;
  criticalRisk: number;
  averageScore: number;
  recent: HistoryItem[];
  byType: { input_type: string; count: number }[];
  byLevel: { risk_level: string; count: number }[];
}

export interface ThreatSource {
  id: string;
  name: string;
  type: string;
  configured: boolean;
  mode: string;
  description: string;
  envVar: string | null;
  lastLookup: string | null;
  okCount: number;
  errorCount: number;
}
