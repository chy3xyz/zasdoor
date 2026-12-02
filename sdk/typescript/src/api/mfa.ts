/**
 * MFA API — TOTP enrollment/verification, recovery codes, policy and IdP linking.
 * Derived from docs/openapi.yaml (tag: MFA).
 */
import type { ZasdoorClient } from '../client.js';
import type {
  IdRecord,
  MfaCodeRequest,
  MfaPolicy,
  MfaPolicyUpdateRequest,
  MfaVerifyFactorRequest,
  RecoveryCodesResult,
  RecoveryNote,
  TotpEnrollResult,
} from '../types.js';

const MFA = '/api/v1/mfa';

export class MfaApi {
  constructor(private readonly client: ZasdoorClient) {}

  /** POST /mfa/totp/enroll — obtain a base32 secret for an authenticator app. */
  enrollTotp(): Promise<TotpEnrollResult> {
    return this.client.post(MFA + '/totp/enroll');
  }

  /** POST /mfa/totp/verify — confirm the code and enable TOTP. */
  verifyTotp(body: MfaCodeRequest): Promise<null> {
    return this.client.post(MFA + '/totp/verify', { body });
  }

  /** POST /mfa/login/finish — public password + TOTP login step. */
  finishLogin(body: { email: string; password: string; code: string }): Promise<unknown> {
    return this.client.post(MFA + '/login/finish', { body, token: false });
  }

  /** POST /mfa/verify — verify a factor for a given user id (login step). */
  verify(body: MfaVerifyFactorRequest): Promise<{ verified: true }> {
    return this.client.post(MFA + '/verify', { body });
  }

  /** GET /mfa/recovery — recovery-code hint (does not reveal stored codes). */
  recoveryHint(): Promise<RecoveryNote> {
    return this.client.get(MFA + '/recovery');
  }

  /** POST /mfa/recovery — regenerate 10 recovery codes, invalidating old ones. */
  regenerateRecoveryCodes(): Promise<RecoveryCodesResult> {
    return this.client.post(MFA + '/recovery');
  }

  /** GET /mfa/policy — current tenant MFA policy. */
  getPolicy(): Promise<MfaPolicy> {
    return this.client.get(MFA + '/policy');
  }

  /** PUT /mfa/policy — update the tenant MFA policy. */
  updatePolicy(body: MfaPolicyUpdateRequest): Promise<null> {
    return this.client.put(MFA + '/policy', { body });
  }

  /** POST /mfa/idps/{id}/start — begin an IdP (e.g. SAML) MFA flow. */
  startIdp(id: number, body?: { redirect_uri?: string }): Promise<unknown> {
    return this.client.post(MFA + '/idps/' + encodeURIComponent(String(id)) + '/start', { body });
  }

  /** GET /mfa/idps/{id}/callback — IdP callback (browser flow). */
  idpCallback(id: number, params?: Record<string, string>): Promise<unknown> {
    return this.client.get(MFA + '/idps/' + encodeURIComponent(String(id)) + '/callback', { query: params, token: false });
  }

  /** GET /mfa/idps — list IdP configurations. */
  listIdps(): Promise<unknown> {
    return this.client.get(MFA + '/idps');
  }

  /** POST /mfa/idps — create an IdP configuration. */
  createIdp(body: Record<string, unknown>): Promise<IdRecord> {
    return this.client.post(MFA + '/idps', { body });
  }

  /** POST /mfa/idps/{id}/link — link an external identity to the current user. */
  linkIdp(id: number, body: Record<string, unknown>): Promise<null> {
    return this.client.post(MFA + '/idps/' + encodeURIComponent(String(id)) + '/link', { body });
  }

  /** POST /mfa/webauthn/login/begin — obtain WebAuthn assertion options (public). */
  webauthnLoginBegin(body: Record<string, unknown>): Promise<unknown> {
    return this.client.post(MFA + '/webauthn/login/begin', { body, token: false });
  }

  /** POST /mfa/webauthn/login/finish — complete a passkey login (public). Sets the token. */
  webauthnLoginFinish(body: Record<string, unknown>): Promise<unknown> {
    return this.client.post(MFA + '/webauthn/login/finish', { body, token: false });
  }

  /** POST /mfa/webauthn/register/begin — obtain WebAuthn creation options. */
  webauthnRegisterBegin(body: Record<string, unknown>): Promise<unknown> {
    return this.client.post(MFA + '/webauthn/register/begin', { body });
  }

  /** POST /mfa/webauthn/register/finish — complete passkey registration. */
  webauthnRegisterFinish(body: Record<string, unknown>): Promise<null> {
    return this.client.post(MFA + '/webauthn/register/finish', { body });
  }

  /** GET /mfa/webauthn/credentials — list the current user's passkey credentials. */
  listWebauthnCredentials(): Promise<unknown> {
    return this.client.get(MFA + '/webauthn/credentials');
  }

  /** DELETE /mfa/webauthn/credentials/{id} — remove a passkey credential. */
  deleteWebauthnCredential(id: number): Promise<null> {
    return this.client.delete(MFA + '/webauthn/credentials/' + encodeURIComponent(String(id)));
  }
}
