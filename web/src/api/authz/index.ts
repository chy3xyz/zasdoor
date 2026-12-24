import { http } from '#ui/api/client';
import { unwrapEnvelope } from '#ui/api/envelope';
import { APP_CONFIG } from '#ui/config';

export interface AuthzPolicyItem {
  id: number;
  tenant_id: number;
  name: string;
  effect: 'allow' | 'deny' | string;
  subject: string;
  resource: string;
  action: string;
  condition: string;
  priority: number;
  enabled: boolean;
}

export interface CreateAuthzPolicyRequest {
  name: string;
  effect: 'allow' | 'deny';
  subject: string;
  resource: string;
  action: string;
  condition?: string;
  priority?: number;
  enabled?: boolean;
}

export interface UpdateAuthzPolicyRequest {
  name?: string;
  effect?: 'allow' | 'deny';
  subject?: string;
  resource?: string;
  action?: string;
  condition?: string;
  priority?: number;
  enabled?: boolean;
}

export interface AuthzDecisionItem {
  id: number;
  tenant_id: number;
  subject_id: number;
  resource: string;
  action: string;
  decision: string;
  source: string;
  policy_id: number;
  created_at: number;
}

const POLICIES_PATH = `${APP_CONFIG.apiPrefix}/iam/authz/policies`;
const DECISIONS_PATH = `${APP_CONFIG.apiPrefix}/iam/authz/decisions`;

export async function listAuthzPolicies(): Promise<AuthzPolicyItem[]> {
  const { data } = await http.get<{ code: number; msg: string; data: AuthzPolicyItem[] }>(POLICIES_PATH);
  return unwrapEnvelope(data);
}

export async function createAuthzPolicy(body: CreateAuthzPolicyRequest): Promise<{ id: number }> {
  const { data } = await http.post<{ code: number; msg: string; data: { id: number } }>(POLICIES_PATH, body);
  return unwrapEnvelope(data);
}

export async function updateAuthzPolicy(id: number, body: UpdateAuthzPolicyRequest): Promise<void> {
  const { data } = await http.put<{ code: number; msg: string; data: unknown }>(`${POLICIES_PATH}/${id}`, body);
  unwrapEnvelope(data);
}

export async function deleteAuthzPolicy(id: number): Promise<void> {
  const { data } = await http.delete<{ code: number; msg: string; data: null }>(`${POLICIES_PATH}/${id}`);
  unwrapEnvelope(data);
}

export async function listAuthzDecisions(): Promise<AuthzDecisionItem[]> {
  const { data } = await http.get<{ code: number; msg: string; data: AuthzDecisionItem[] }>(DECISIONS_PATH);
  return unwrapEnvelope(data);
}
