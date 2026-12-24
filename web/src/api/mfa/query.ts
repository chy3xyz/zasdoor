import { http } from '#ui/api/client';
import { unwrapEnvelope } from '#ui/api/envelope';

import { idpById, idpStart, MFA_PATH } from './path';
import type {
  CreateIdpRequest,
  IdpItem,
  MfaPolicy,
  PublicIdpItem,
  RecoveryCodesResult,
  SetPolicyRequest,
  StartIdpLoginResult,
  TotpEnrollResult,
  UpdateIdpRequest,
  VerifyCodeRequest,
} from './types';

async function postEnvelope<T>(path: string, body: unknown): Promise<T> {
  const { data } = await http.post<{ code: number; msg: string; data: T }>(path, body);
  return unwrapEnvelope(data);
}

async function getEnvelope<T>(path: string): Promise<T> {
  const { data } = await http.get<{ code: number; msg: string; data: T }>(path);
  return unwrapEnvelope(data);
}

export async function enrollTotp(): Promise<TotpEnrollResult> {
  return postEnvelope<TotpEnrollResult>(MFA_PATH.totpEnroll, {});
}

export async function verifyTotp(body: VerifyCodeRequest): Promise<void> {
  await postEnvelope<null>(MFA_PATH.totpVerify, body);
}

export async function generateRecoveryCodes(): Promise<RecoveryCodesResult> {
  return postEnvelope<RecoveryCodesResult>(MFA_PATH.recovery, {});
}

export async function getMfaPolicy(): Promise<MfaPolicy> {
  return getEnvelope<MfaPolicy>(MFA_PATH.policy);
}

export async function listIdps(): Promise<IdpItem[]> {
  return getEnvelope<IdpItem[]>(MFA_PATH.idps);
}

export async function listPublicIdps(): Promise<PublicIdpItem[]> {
  return getEnvelope<PublicIdpItem[]>(MFA_PATH.publicIdps);
}

export async function createIdp(body: CreateIdpRequest): Promise<{ id: number }> {
  return postEnvelope<{ id: number }>(MFA_PATH.idps, body);
}

export async function updateIdp(id: number, body: UpdateIdpRequest): Promise<{ id: number }> {
  const { data } = await http.put<{ code: number; msg: string; data: { id: number } }>(idpById(id), body);
  return unwrapEnvelope(data);
}

export async function deleteIdp(id: number): Promise<void> {
  const { data } = await http.delete<{ code: number; msg: string; data: { id: number } }>(idpById(id));
  unwrapEnvelope(data);
}

export async function startIdpLogin(id: number, redirect_to = '/'): Promise<StartIdpLoginResult> {
  return postEnvelope<StartIdpLoginResult>(idpStart(id), { redirect_to });
}

export async function setMfaPolicy(body: SetPolicyRequest): Promise<void> {
  const { data } = await http.put<{ code: number; msg: string; data: null }>(MFA_PATH.policy, body);
  unwrapEnvelope(data);
}
