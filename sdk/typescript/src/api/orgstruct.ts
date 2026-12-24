/**
 * OrgStruct API — Groups, Domains and Instances (/api/v1/iam/*).
 */
import type { ZasdoorClient } from '../client.js';

export interface InstanceItem {
  id: number;
  tenant_id: number;
  name: string;
  domain: string;
  config_json: string;
  active: boolean;
}

export class OrgStructApi {
  constructor(private readonly client: ZasdoorClient) {}

  listInstances(): Promise<InstanceItem[]> {
    return this.client.get('/api/v1/iam/instances');
  }

  createInstance(body: {
    name: string;
    domain?: string;
    config_json?: string;
    active?: boolean;
  }): Promise<{ id: number }> {
    return this.client.post('/api/v1/iam/instances', body);
  }

  updateInstance(
    id: number,
    body: { name?: string; domain?: string; config_json?: string; active?: boolean },
  ): Promise<null> {
    return this.client.put(`/api/v1/iam/instances/${id}`, body);
  }

  deleteInstance(id: number): Promise<null> {
    return this.client.delete(`/api/v1/iam/instances/${id}`);
  }
}
