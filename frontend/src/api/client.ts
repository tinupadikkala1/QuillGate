export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api/v1';

export interface ProfileItem {
  id: number;
  name: string;
  rank: number;
  kem: string[];
  sig: string[];
  category: string;
  enabled: boolean;
  disabled_reason: string | null;
  allowed_by_policy: boolean;
  estimated_overhead_bytes: number;
  note: string | null;
}

export interface RiskAssessment {
  model_version: number;
  document_type: string;
  urgency: string;
  size_bytes: number;
  mosca: {
    x_years: number;
    y_years: number;
    z_years: number;
    sum_years: number;
    at_risk: boolean;
    tier: number;
    margin_years: number;
  };
  weights_preset: string;
  weights: Record<string, number>;
  metrics_source: string;
  candidates: number[];
  blocked: Array<{ profile_id: number; reason: string }>;
  ranking: Array<{
    profile_id: number;
    score: number;
    norm: Record<string, number>;
    metrics: Record<string, number>;
  }>;
  recommended_profile_id: number | null;
  rationale: string[];
}

export interface DeploymentIndexResponse {
  source: string;
  run_id: string | null;
  context: string;
  preset: string;
  weights: Record<string, number>;
  size_bytes: number;
  ranking: Array<{
    rank: number;
    profile_id: number;
    profile_name: string;
    score: number;
    norm: Record<string, number>;
    metrics: Record<string, number>;
    on_pareto: boolean;
    policy_status: string;
    metric_source: string;
  }>;
  pareto_front: number[];
  notes: string[];
}

export interface FuzzOperator {
  id: string;
  layer: string;
  title: string;
  expect: 'reject' | 'warn';
  checks: string[];
  errors: string[];
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const msg = body?.error?.message ?? `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return (await res.json()) as T;
}
