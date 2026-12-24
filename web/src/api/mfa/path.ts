import { APP_CONFIG } from '#ui/config';

export const MFA_PATH = {
  totpEnroll: `${APP_CONFIG.apiPrefix}/mfa/totp/enroll`,
  totpVerify: `${APP_CONFIG.apiPrefix}/mfa/totp/verify`,
  verifyFactor: `${APP_CONFIG.apiPrefix}/mfa/verify`,
  recovery: `${APP_CONFIG.apiPrefix}/mfa/recovery`,
  policy: `${APP_CONFIG.apiPrefix}/mfa/policy`,
  idps: `${APP_CONFIG.apiPrefix}/mfa/idps`,
  publicIdps: `${APP_CONFIG.apiPrefix}/mfa/idps/public`,
} as const;

export const idpById = (id: number | string) => `${MFA_PATH.idps}/${id}`;
export const idpStart = (id: number | string) => `${MFA_PATH.idps}/${id}/start`;
export const idpLink = (id: number | string) => `${MFA_PATH.idps}/${id}/link`;
