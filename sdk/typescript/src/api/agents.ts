/**
 * Agents API — machine identities, token issuance/verification and invocation.
 * Derived from docs/openapi.yaml (tag: Agents).
 */
import { pageQuery, type ZasdoorClient } from '../client.js';
import type {
  Agent,
  AgentInvokeRequest,
  AgentIssueTokenRequest,
  AgentTokenResult,
  AgentVerifyResult,
  CreateAgentRequest,
  IdRecord,
  PageParams,
  PagedData,
} from '../types.js';

const AGENTS = '/api/v1/agents';

export class AgentsApi {
  constructor(private readonly client: ZasdoorClient) {}

  /** GET /agents — paginated list of agents visible to the caller. */
  list(params?: PageParams): Promise<PagedData<Agent>> {
    return this.client.get(AGENTS, { query: pageQuery(params) });
  }

  /** POST /agents — create a machine identity. */
  create(body: CreateAgentRequest): Promise<IdRecord> {
    return this.client.post(AGENTS, { body });
  }

  /** GET /agents/{id} — fetch an agent by id. */
  get(id: number): Promise<Agent> {
    return this.client.get(AGENTS + '/' + encodeURIComponent(String(id)));
  }

  /** POST /agents/{id}/deactivate — revoke an agent identity. */
  deactivate(id: number): Promise<null> {
    return this.client.post(AGENTS + '/' + encodeURIComponent(String(id)) + '/deactivate');
  }

  /** POST /agents/{id}/token — issue a short-lived agent access token. */
  issueToken(id: number, body?: AgentIssueTokenRequest): Promise<AgentTokenResult> {
    return this.client.post(AGENTS + '/' + encodeURIComponent(String(id)) + '/token', { body });
  }

  /** POST /agents/token/verify — validate an agent token's signature/claims. */
  verifyToken(token: string): Promise<AgentVerifyResult> {
    return this.client.post(AGENTS + '/token/verify', { body: { token } });
  }

  /** POST /agents/{id}/invoke — invoke an operation with capability/budget enforcement. */
  invoke(id: number, body?: AgentInvokeRequest): Promise<unknown> {
    return this.client.post(AGENTS + '/' + encodeURIComponent(String(id)) + '/invoke', { body });
  }
}
