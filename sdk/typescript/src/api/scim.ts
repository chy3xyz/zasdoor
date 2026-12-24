/**
 * SCIM 2.0 Admin Token Management API (/api/v1/scim/tokens).
 */
import type { ZasdoorClient } from '../client.js';

export interface ScimTokenMeta {
  id: number;
  tenant_id: number;
  enabled: boolean;
  created_at: number;
}

export interface ScimMintedToken {
  id: number;
  tenant_id: number;
  token: string;
}

export class ScimApi {
  constructor(private readonly client: ZasdoorClient) {}

  listTokens(): Promise<ScimTokenMeta[]> {
    return this.client.get('/api/v1/scim/tokens');
  }

  createToken(): Promise<ScimMintedToken> {
    return this.client.post('/api/v1/scim/tokens', {});
  }

  revokeToken(id: number): Promise<{ id: number; enabled: boolean }> {
    return this.client.delete(`/api/v1/scim/tokens/${id}`);
  }
}
