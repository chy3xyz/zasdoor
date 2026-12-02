/**
 * Auth API — registration, login, session and self-service profile.
 * Derived from docs/openapi.yaml (tag: Auth).
 */
import { ZasdoorClient } from './client.js';
import type {
  ChangePasswordRequest,
  ForgotPasswordRequest,
  IdRecord,
  LoginRequest,
  LoginResult,
  RegisterRequest,
  ResetPasswordRequest,
  UpdateProfileRequest,
  User,
  VerifyEmailRequest,
  MfaCodeRequest,
} from './types.js';

export class AuthApi {
  constructor(private readonly client: ZasdoorClient) {}

  /** POST /api/v1/auth/register — public, rate limited. Sets the client token on success. */
  async register(body: RegisterRequest): Promise<LoginResult> {
    const result = await this.client.post<LoginResult>('/api/v1/auth/register', { body, token: false });
    this.client.setToken(result.token);
    return result;
  }

  /**
   * POST /api/v1/auth/login — public, rate limited.
   * Sets the client token when the response contains one; when MFA is required
   * the server responds 403 and ZasdoorError is thrown with the MFA hint.
   */
  async login(body: LoginRequest): Promise<LoginResult> {
    const result = await this.client.post<LoginResult>('/api/v1/auth/login', { body, token: false });
    if (result && typeof result.token === 'string') this.client.setToken(result.token);
    return result;
  }

  /** POST /api/v1/auth/logout — invalidate the current session token. */
  async logout(): Promise<null> {
    const result = await this.client.post<null>('/api/v1/auth/logout');
    this.client.setToken(undefined);
    return result;
  }

  /** GET /api/v1/auth/me — the authenticated user. */
  me(): Promise<User> {
    return this.client.get<User>('/api/v1/auth/me');
  }

  /** POST /api/v1/auth/forgot-password — public. */
  forgotPassword(body: ForgotPasswordRequest): Promise<null> {
    return this.client.post<null>('/api/v1/auth/forgot-password', { body, token: false });
  }

  /** POST /api/v1/auth/reset-password — public. */
  resetPassword(body: ResetPasswordRequest): Promise<null> {
    return this.client.post<null>('/api/v1/auth/reset-password', { body, token: false });
  }

  /** POST /api/v1/auth/verify-email — public. */
  verifyEmail(body: VerifyEmailRequest): Promise<null> {
    return this.client.post<null>('/api/v1/auth/verify-email', { body, token: false });
  }

  /** POST /api/v1/auth/send-verification — resend the verification email. */
  sendVerification(body?: { user_id?: number }): Promise<null> {
    return this.client.post<null>('/api/v1/auth/send-verification', { body });
  }

  /** PUT /api/v1/auth/profile — update the current user's profile. */
  updateProfile(body: UpdateProfileRequest): Promise<User> {
    return this.client.put<User>('/api/v1/auth/profile', { body });
  }

  /** PUT /api/v1/auth/password — change the current user's password. */
  changePassword(body: ChangePasswordRequest): Promise<null> {
    return this.client.put<null>('/api/v1/auth/password', { body });
  }

  /** POST /api/v1/mfa/login/finish — public second-factor login step. Sets the token on success. */
  async finishMfaLogin(body: { email: string; password: string } & MfaCodeRequest): Promise<LoginResult> {
    const result = await this.client.post<LoginResult>('/api/v1/mfa/login/finish', { body, token: false });
    if (result && typeof result.token === 'string') this.client.setToken(result.token);
    return result;
  }

  /** POST /api/v1/auth/saml/exchange — public one-time SAML ticket exchange. */
  async exchangeSamlTicket(body: { ticket: string }): Promise<LoginResult> {
    const result = await this.client.post<LoginResult>('/api/v1/auth/saml/exchange', { body, token: false });
    if (result && typeof result.token === 'string') this.client.setToken(result.token);
    return result;
  }
}

// Re-exported here for convenience; the wire schema only returns an id for some actions.
export type { IdRecord };
