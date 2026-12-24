/**
 * Audit Logs & Tenants Admin APIs (/api/v1/audit-logs, /api/v1/tenants).
 */
import type { ZasdoorClient } from '../client.js';
import { pageQuery } from '../client.js';

export interface AuditLogEntry {
  id: number;
  tenant_id: number;
  actor_id: number;
  actor_email: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: string;
  ip: string;
  created_at: number;
}

export interface TenantItem {
  id: number;
  name: string;
  slug: string;
  enabled: boolean;
}

export class AuditApi {
  constructor(private readonly client: ZasdoorClient) {}

  list(page = 1, pageSize = 20): Promise<{ list: AuditLogEntry[]; total: number }> {
    return this.client.get(`/api/v1/audit-logs${pageQuery({ page, page_size: pageSize })}`);
  }
}

export class TenantsApi {
  constructor(private readonly client: ZasdoorClient) {}

  list(page = 1, pageSize = 20): Promise<{ list: TenantItem[]; total: number }> {
    return this.client.get(`/api/v1/tenants${pageQuery({ page, page_size: pageSize })}`);
  }

  create(body: { name: string; slug: string }): Promise<{ id: number }> {
    return this.client.post('/api/v1/tenants', body);
  }
}
