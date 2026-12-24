export interface TotpEnrollResult {
  secret: string;
}

export interface VerifyCodeRequest {
  code: string;
}

export interface RecoveryCodesResult {
  codes: string[];
}

export interface MfaPolicy {
  require_mfa: boolean;
  allow_recovery_codes: boolean;
  allow_totp: boolean;
}

export interface SetPolicyRequest {
  require_mfa?: boolean;
  allow_recovery_codes?: boolean;
  allow_totp?: boolean;
}

/** Provider config stored as a JSON string inside the IdentityProvider row. */
export interface IdpConfig {
  authorize_url: string;
  token_url?: string;
  userinfo_url?: string;
  client_id: string;
  client_secret?: string;
  redirect_uri: string;
  scope?: string;
}

export interface IdpItem {
  id: number;
  name: string;
  provider_type: string;
  enabled: boolean;
}

export interface PublicIdpItem {
  id: number;
  name: string;
  provider_type: string;
}

export interface CreateIdpRequest {
  name: string;
  provider_type: string;
  /** JSON.stringify(IdpConfig | SamlConfig) — the API stores this as the config blob. */
  config: string;
}

export interface UpdateIdpRequest {
  name?: string;
  provider_type?: string;
  config?: string;
  enabled?: boolean;
}

export interface StartIdpLoginResult {
  authorize_url: string;
  state: string;
}
