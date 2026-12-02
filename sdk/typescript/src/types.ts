/**
 * Shared model types for the Zasdoor HTTP API.
 *
 * Mirrors the component schemas declared in docs/openapi.yaml. Field names use
 * the wire format (snake_case) of the JSON API.
 */

export interface Envelope<T> {
  /** Business status code; 0 means success. */
  code: number;
  /** Human-readable status message. */
  msg: string;
  /** Response payload. Null for operations that return no data. */
  data: T;
}

export interface PagedData<T> {
  list: T[];
  total: number;
  page: number;
  pageSize: number;
}

export interface HealthStatus {
  status: 'UP' | 'READY';
}

export interface User {
  id: number;
  name: string;
  email: string;
  verified: boolean;
  admin: boolean;
  tenant_id: number;
  created_at: number;
  updated_at: number;
}

export interface LoginResult {
  token: string;
  user: User;
}

export interface TaskStatusCounts {
  pending: number;
  claimed: number;
  done: number;
  failed: number;
  canceled: number;
}

export interface SystemInfo {
  app: string;
  version: string;
  uptime_seconds: number;
  db: string;
  mail: { smtp: boolean; console: boolean };
  cache_entries: number;
  modules: number;
  tasks: TaskStatusCounts;
}

export interface SystemDashboard {
  users: { total: number; registered_last_7d: number[] };
  tasks: TaskStatusCounts;
  files: number;
  notifications: number;
  tenants: number;
  cache_entries: number;
}

/* ------------------------------------------------------------------ auth */

export interface RegisterRequest {
  name: string;
  email: string;
  password: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface ForgotPasswordRequest {
  email: string;
}

export interface ResetPasswordRequest {
  user_id: number;
  token: string;
  new_password: string;
}

export interface VerifyEmailRequest {
  user_id: number;
  token: string;
}

export interface UpdateProfileRequest {
  name?: string;
  email?: string;
  phone?: string;
  address?: string;
}

export interface ChangePasswordRequest {
  old_password: string;
  new_password: string;
}

/* ------------------------------------------------------------------- iam */

export interface Organization {
  id: number;
  name: string;
  description: string;
  domain: string;
  active: boolean;
  created_at: number;
}

export interface Project {
  id: number;
  name: string;
  description: string;
  active: boolean;
  created_at: number;
}

export interface Application {
  id: number;
  project_id: number;
  name: string;
  type: string;
  client_id: string;
  redirect_uris: string;
  grant_types: string;
  response_types: string;
  scopes: string;
  access_token_ttl: number;
  refresh_token_ttl: number;
  pkce_required: boolean;
  active: boolean;
}

export interface Role {
  id: number;
  project_id: number;
  key: string;
  name: string;
  permissions: string;
}

export interface IamSession {
  id: number;
  user_id: number;
  client_id: number;
  device_id: string;
  ip: string;
  user_agent: string;
  auth_method: string;
  last_seen_at: number;
  expires_at: number;
  revoked_at: number;
}

export interface AuthzCheckRequest {
  subject_id: number;
  resource: string;
  action: string;
  project_id?: number;
  resource_id?: number;
  tenant_id?: number;
}

export interface AuthzCheckResult {
  allowed: boolean;
  decision: 'allow' | 'deny' | 'unknown';
  source: 'none' | 'role' | 'policy';
  policy_id: number | null;
}

export interface CreateOrganizationRequest {
  name: string;
  description?: string;
  domain?: string;
}

export interface CreateProjectRequest {
  name: string;
  description?: string;
  org_id?: number;
}

export interface CreateApplicationRequest {
  name: string;
  type?: 'web' | 'spa' | 'native' | 'machine';
  redirect_uris?: string;
  post_logout_redirect_uris?: string;
  allowed_origins?: string;
  grant_types?: string;
  response_types?: string;
  scopes?: string;
  access_token_ttl?: number;
  refresh_token_ttl?: number;
  pkce_required?: boolean;
}

export interface CreateRoleRequest {
  key: string;
  name: string;
  permissions?: string;
}

export interface AssignRoleRequest {
  user_id: number;
  project_id?: number;
}

/** Generic record returned by low-verbosity IAM endpoints. */
export interface IdRecord {
  id: number;
}

/* ------------------------------------------------------------------ oauth */

export type OAuthGrantType =
  | 'authorization_code'
  | 'client_credentials'
  | 'refresh_token'
  | 'urn:ietf:params:oauth:grant-type:device_code'
  | 'urn:ietf:params:oauth:grant-type:token-exchange';

export interface OAuthTokenRequest {
  grant_type: OAuthGrantType;
  client_id?: string;
  client_secret?: string;
  code?: string;
  redirect_uri?: string;
  code_verifier?: string;
  scope?: string;
  refresh_token?: string;
  device_code?: string;
  subject_token?: string;
  subject_token_type?: string;
  actor_token?: string;
  actor_token_type?: string;
  requested_token_type?: string;
  audience?: string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  id_token?: string;
  refresh_token?: string;
  scope: string;
  issued_token_type?: string;
}

export interface OAuthIntrospectRequest {
  token: string;
}

export interface OAuthIntrospection {
  active: boolean;
  sub?: string | null;
  scope?: string | null;
  client_id?: string | null;
  exp?: number | null;
}

export interface OAuthRevokeRequest {
  token: string;
}

export interface OAuthUserInfo {
  sub: string;
  name?: string;
  email?: string;
}

export interface OAuthError {
  error: string;
  error_description?: string;
  error_uri?: string;
}

/* -------------------------------------------------------------------- mfa */

export interface MfaPolicy {
  require_mfa: boolean;
  allow_recovery_codes: boolean;
  allow_totp: boolean;
}

export type MfaPolicyUpdateRequest = Partial<MfaPolicy>;

export interface MfaCodeRequest {
  code: string;
}

export interface MfaVerifyFactorRequest {
  user_id: number;
  code: string;
}

export interface TotpEnrollResult {
  secret: string;
}

export interface RecoveryNote {
  note: string;
}

export interface RecoveryCodesResult {
  codes: string[];
}

/* ----------------------------------------------------------------- web3 */

export interface Web3NonceRequest {
  address: string;
  domain: string;
}

export interface Web3NonceResult {
  nonce: string;
  ttl: number;
}

export interface Web3VerifyRequest {
  message: string;
  signature: string;
  domain: string;
}

export interface Web3VerifyResult {
  token: string | null;
  user_id: number;
  needs_bind?: boolean;
}

export interface Web3BindRequest {
  chain: string;
  address: string;
}

export interface Web3BindResult {
  address: string;
  chain: string;
}

/* --------------------------------------------------------------- agents */

export interface Agent {
  id: number;
  name: string;
  owner_user_id: number;
  budget: number;
  budget_period_seconds: number;
  expires_at: number;
  active: boolean;
}

export interface CreateAgentRequest {
  name: string;
  description?: string;
  capabilities?: string;
  scopes?: string;
  budget?: number;
  period_seconds?: number;
  expires_at?: number;
}

export interface AgentIssueTokenRequest {
  ttl?: number;
}

export interface AgentTokenResult {
  access_token: string;
  token_type: 'Bearer';
}

export interface AgentVerifyTokenRequest {
  token: string;
}

export interface AgentVerifyResult {
  valid: boolean;
  reason?: string;
  payload?: Record<string, unknown>;
}

/** Payload accepted by POST /api/v1/agents/{id}/invoke. The API envelope returns the raw result. */
export interface AgentInvokeRequest {
  operation?: string;
  capability?: string;
  input?: unknown;
  [key: string]: unknown;
}

/** Query parameters accepted by the paginated list endpoints. */
export interface PageParams {
  page?: number;
  pageSize?: number;
}
