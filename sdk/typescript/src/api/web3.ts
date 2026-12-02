/**
 * Web3 API — Sign-In With Ethereum (SIWE), wallet binding and DID resolution.
 * Derived from docs/openapi.yaml (tag: Web3).
 */
import type { ZasdoorClient } from '../client.js';
import type {
  Web3BindRequest,
  Web3BindResult,
  Web3NonceRequest,
  Web3NonceResult,
  Web3VerifyRequest,
  Web3VerifyResult,
} from '../types.js';

const WEB3 = '/api/v1/web3';

export class Web3Api {
  constructor(private readonly client: ZasdoorClient) {}

  /** POST /web3/siwe/nonce — public, single-use nonce bound to (domain, address). */
  nonce(body: Web3NonceRequest): Promise<Web3NonceResult> {
    return this.client.post(WEB3 + '/siwe/nonce', { body, token: false });
  }

  /**
   * POST /web3/siwe/verify — public. Sets the client token when a JWT is returned
   * (i.e. the wallet is already bound to a user).
   */
  async verify(body: Web3VerifyRequest): Promise<Web3VerifyResult> {
    const result = await this.client.post<Web3VerifyResult>(WEB3 + '/siwe/verify', { body, token: false });
    if (result && typeof result.token === 'string') this.client.setToken(result.token);
    return result;
  }

  /** POST /web3/wallet/bind — bind the current wallet to the authenticated user. */
  bindWallet(body: Web3BindRequest): Promise<Web3BindResult> {
    return this.client.post(WEB3 + '/wallet/bind', { body });
  }

  /** GET /web3/wallets — list the authenticated user's wallets with DIDs. */
  listWallets(): Promise<unknown> {
    return this.client.get(WEB3 + '/wallets');
  }

  /** GET /web3/did/resolve — resolve a did:zasdoor identifier. */
  resolveDid(did: string): Promise<unknown> {
    return this.client.get(WEB3 + '/did/resolve', { query: { did } });
  }
}
