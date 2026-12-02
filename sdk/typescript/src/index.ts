/**
 * @zasdoor/sdk — tiny, dependency-free TypeScript SDK for the Zasdoor HTTP API.
 *
 * Generated-style wrapper around docs/openapi.yaml. All methods return the
 * unwrapped data field of the {code,msg,data} envelope; failures throw ZasdoorError.
 */
import { ZasdoorClient, type ClientOptions } from './client.js';
import { AuthApi } from './auth.js';
import { IamApi } from './api/iam.js';
import { OAuthApi } from './api/oauth.js';
import { MfaApi } from './api/mfa.js';
import { AgentsApi } from './api/agents.js';
import { Web3Api } from './api/web3.js';
import { SystemApi } from './api/system.js';

export { ZasdoorClient, ZasdoorError, pageQuery } from './client.js';
export type { ClientOptions, RequestOptions } from './client.js';
export { AuthApi } from './auth.js';
export { IamApi } from './api/iam.js';
export { OAuthApi } from './api/oauth.js';
export { MfaApi } from './api/mfa.js';
export { AgentsApi } from './api/agents.js';
export { Web3Api } from './api/web3.js';
export { SystemApi } from './api/system.js';
export * from './types.js';

/** All API groups bundled around a single client. */
export class ZasdoorSDK {
  readonly client: ZasdoorClient;
  readonly auth: AuthApi;
  readonly iam: IamApi;
  readonly oauth: OAuthApi;
  readonly mfa: MfaApi;
  readonly agents: AgentsApi;
  readonly web3: Web3Api;
  readonly system: SystemApi;

  constructor(options: ClientOptions = {}) {
    this.client = new ZasdoorClient(options);
    this.auth = new AuthApi(this.client);
    this.iam = new IamApi(this.client);
    this.oauth = new OAuthApi(this.client);
    this.mfa = new MfaApi(this.client);
    this.agents = new AgentsApi(this.client);
    this.web3 = new Web3Api(this.client);
    this.system = new SystemApi(this.client);
  }

  /** Set the JWT used by all authenticated API groups. */
  setToken(token: string | undefined): void {
    this.client.setToken(token);
  }

  /** Current JWT, if any. */
  getToken(): string | undefined {
    return this.client.getToken();
  }
}

export default ZasdoorSDK;
