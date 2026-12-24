import { http } from '#ui/api/client';
import { unwrapEnvelope } from '#ui/api/envelope';
import { APP_CONFIG } from '#ui/config';

export interface ScimTokenItem {
  id: number;
  tenant_id: number;
  enabled: boolean;
  created_at: number;
}

export interface CreateScimTokenResult {
  id: number;
  tenant_id: number;
  token: string;
}

const BASE = `${APP_CONFIG.apiPrefix}/scim/tokens`;

export async function listScimTokens(): Promise<ScimTokenItem[]> {
  const { data } = await http.get<{ code: number; msg: string; data: ScimTokenItem[] }>(BASE);
  return unwrapEnvelope(data);
}

export async function createScimToken(): Promise<CreateScimTokenResult> {
  const { data } = await http.post<{ code: number; msg: string; data: CreateScimTokenResult }>(BASE, {});
  return unwrapEnvelope(data);
}

export async function revokeScimToken(id: number): Promise<void> {
  const { data } = await http.delete<{ code: number; msg: string; data: { id: number; enabled: boolean } }>(
    `${BASE}/${id}`,
  );
  unwrapEnvelope(data);
}
