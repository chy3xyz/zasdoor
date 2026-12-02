/**
 * OAuth2 / OIDC protocol API — raw (non-enveloped) responses at the server root.
 * Derived from docs/openapi.yaml (tag: OAuth2 / OIDC).
 */
import type { ZasdoorClient } from '../client.js';
import type {
  OAuthError,
  OAuthGrantType,
  OAuthIntrospectRequest,
  OAuthIntrospection,
  OAuthRevokeRequest,
  OAuthTokenRequest,
  OAuthTokenResponse,
  OAuthUserInfo,
} from '../types.js';

export interface OAuthTokenOptions extends Partial<Omit<OAuthTokenRequest, 'grant_type'>> {
  grant_type: OAuthGrantType;
}

export class OAuthApi {
  constructor(private readonly client: ZasdoorClient) {}

  /**
   * POST /oauth/token — application/x-www-form-urlencoded; raw OAuth JSON.
   * Throws OAuthError-shaped ZasdoorError on RFC 6749 errors (non-2xx).
   */
  token(body: OAuthTokenRequest | OAuthTokenOptions): Promise<OAuthTokenResponse | OAuthError> {
    return this.client.post('/oauth/token', { form: body, token: false });
  }

  /** POST /oauth/introspect — RFC 7662; raw response. */
  introspect(body: OAuthIntrospectRequest): Promise<OAuthIntrospection> {
    return this.client.post('/oauth/introspect', { form: body, token: false });
  }

  /** POST /oauth/revoke — RFC 7009; returns an empty body. */
  revoke(body: OAuthRevokeRequest): Promise<string | null> {
    return this.client.post('/oauth/revoke', { form: body, token: false });
  }

  /** GET /oauth/userinfo — requires a bearer access token. */
  userInfo(token?: string): Promise<OAuthUserInfo> {
    return this.client.get('/oauth/userinfo', token ? { token } : undefined);
  }

  /** GET /.well-known/openid-configuration — raw discovery document. */
  discovery(): Promise<Record<string, unknown>> {
    return this.client.get('/.well-known/openid-configuration', { token: false });
  }

  /** GET /.well-known/jwks.json — raw JWKS document. */
  jwks(): Promise<Record<string, unknown>> {
    return this.client.get('/.well-known/jwks.json', { token: false });
  }
}
