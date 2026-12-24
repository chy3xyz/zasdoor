/**
 * Authorization Policies & Decisions API (/api/v1/iam/authz/*).
 */
import type { ZasdoorClient } from '../client.js';

export interface AuthzPolicy {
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

export interface AuthzDecision {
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

export class AuthzApi {
  constructor(private readonly client: ZasdoorClient) {}

  listPolicies(): Promise<AuthzPolicy[]> {
    return this.client.get('/api/v1/iam/authz/policies');
  }

  createPolicy(body: {
    name: string;
    effect: 'allow' | 'deny';
    subject: string;
    resource: string;
    action: string;
    condition?: string;
    priority?: number;
    enabled?: boolean;
  }): Promise<{ id: number }> {
    return this.client.post('/api/v1/iam/authz/policies', body);
  }

  updatePolicy(
    id: number,
    body: Partial<Omit<AuthzPolicy, 'id' | 'tenant_id'>>,
  ): Promise<null> {
    return this.client.put(`/api/v1/iam/authz/policies/${id}`, body);
  }

  deletePolicy(id: number): Promise<null> {
    return this.client.delete(`/api/v1/iam/authz/policies/${id}`);
  }

  listDecisions(): Promise<AuthzDecision[]> {
    return this.client.get('/api/v1/iam/authz/decisions');
  }
}
