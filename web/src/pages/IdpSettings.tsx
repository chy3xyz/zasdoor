import { For, Show, createSignal, onMount } from 'solid-js';
import { useToast } from '#ui/components';

import { createIdp, deleteIdp, listIdps, toApiError, updateIdp } from '#ui/api';
import type { IdpItem } from '#ui/api';
import { useI18n } from '#ui/i18n';

function IdpSettings() {
  const { t } = useI18n();
  const toast = useToast();
  const [idps, setIdps] = createSignal<IdpItem[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [creating, setCreating] = createSignal(false);
  const [showForm, setShowForm] = createSignal(false);

  // Create form (OIDC / OAuth2 / SAML)
  const [name, setName] = createSignal('');
  const [providerType, setProviderType] = createSignal('oidc');
  const [authorizeUrl, setAuthorizeUrl] = createSignal('');
  const [tokenUrl, setTokenUrl] = createSignal('');
  const [userinfoUrl, setUserinfoUrl] = createSignal('');
  const [clientId, setClientId] = createSignal('');
  const [clientSecret, setClientSecret] = createSignal('');
  const [redirectUri, setRedirectUri] = createSignal('');
  const [scope, setScope] = createSignal('openid profile email');
  // SAML fields
  const [idpEntityId, setIdpEntityId] = createSignal('');
  const [ssoUrl, setSsoUrl] = createSignal('');
  const [pinnedCert, setPinnedCert] = createSignal('');
  const [emailAttribute, setEmailAttribute] = createSignal('email');

  const load = async () => {
    setLoading(true);
    try {
      setIdps(await listIdps());
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setLoading(false);
    }
  };

  onMount(() => {
    void load();
  });

  const resetForm = () => {
    setName('');
    setProviderType('oidc');
    setAuthorizeUrl('');
    setTokenUrl('');
    setUserinfoUrl('');
    setClientId('');
    setClientSecret('');
    setRedirectUri('');
    setScope('openid profile email');
    setIdpEntityId('');
    setSsoUrl('');
    setPinnedCert('');
    setEmailAttribute('email');
  };

  const onCreate = async (e: SubmitEvent) => {
    e.preventDefault();
    if (creating()) return;
    const type = providerType().trim() || 'oidc';
    const config =
      type === 'saml'
        ? {
            idp_entity_id: idpEntityId().trim(),
            sso_url: ssoUrl().trim(),
            pinned_certs: [pinnedCert().trim()].filter(Boolean),
            email_attribute: emailAttribute().trim() || 'email',
          }
        : {
            authorize_url: authorizeUrl().trim(),
            token_url: tokenUrl().trim(),
            userinfo_url: userinfoUrl().trim(),
            client_id: clientId().trim(),
            client_secret: clientSecret().trim(),
            redirect_uri: redirectUri().trim(),
            scope: scope().trim(),
          };
    setCreating(true);
    try {
      await createIdp({
        name: name().trim(),
        provider_type: type,
        config: JSON.stringify(config),
      });
      toast.show(t('idp.created'), 'success');
      resetForm();
      setShowForm(false);
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setCreating(false);
    }
  };

  const onToggleEnabled = async (idp: IdpItem) => {
    try {
      await updateIdp(idp.id, { enabled: !idp.enabled });
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  const onDelete = async (idp: IdpItem) => {
    if (!window.confirm(t('common.confirmDelete').replace('{name}', idp.name))) return;
    try {
      await deleteIdp(idp.id);
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  return (
    <div class="space-y-4">
      <div class="flex items-start justify-between">
        <div>
          <h2 class="text-xl font-semibold">{t('idp.title')}</h2>
          <p class="text-sm text-base-content/60">{t('idp.subtitle')}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" onClick={() => setShowForm(!showForm())}>
          {showForm() ? t('common.cancel') : t('idp.new')}
        </button>
      </div>

      <Show when={showForm()}>
        <form onSubmit={onCreate} class="card bg-base-100 shadow-sm">
          <div class="card-body gap-3">
            <h3 class="card-title text-base">{t('idp.newTitle')}</h3>
            <div class="grid gap-3 md:grid-cols-2">
              <label class="form-control w-full">
                <span class="label-text mb-1">{t('common.name')}</span>
                <input type="text" class="input input-bordered input-sm" value={name()} onInput={(e) => setName(e.currentTarget.value)} placeholder={t('idp.namePlaceholder')} required />
              </label>
              <label class="form-control w-full">
                <span class="label-text mb-1">{t('idp.type')}</span>
                <select class="select select-bordered select-sm" value={providerType()} onChange={(e) => setProviderType(e.currentTarget.value)}>
                  <option value="oidc">oidc</option>
                  <option value="oauth2">oauth2</option>
                  <option value="saml">saml</option>
                </select>
              </label>
              <Show
                when={providerType() === 'saml'}
                fallback={
                  <>
                    <label class="form-control w-full md:col-span-2">
                      <span class="label-text mb-1">{t('idp.authorizeUrl')}</span>
                      <input type="url" class="input input-bordered input-sm font-mono" value={authorizeUrl()} onInput={(e) => setAuthorizeUrl(e.currentTarget.value)} placeholder="https://idp.example.com/oauth2/authorize" required />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">{t('idp.tokenUrl')}</span>
                      <input type="url" class="input input-bordered input-sm font-mono" value={tokenUrl()} onInput={(e) => setTokenUrl(e.currentTarget.value)} placeholder="https://idp.example.com/oauth2/token" />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">{t('idp.userinfoUrl')}</span>
                      <input type="url" class="input input-bordered input-sm font-mono" value={userinfoUrl()} onInput={(e) => setUserinfoUrl(e.currentTarget.value)} placeholder="https://idp.example.com/oauth2/userinfo" />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">Client ID</span>
                      <input type="text" class="input input-bordered input-sm font-mono" value={clientId()} onInput={(e) => setClientId(e.currentTarget.value)} required />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">Client Secret</span>
                      <input type="password" class="input input-bordered input-sm font-mono" value={clientSecret()} onInput={(e) => setClientSecret(e.currentTarget.value)} />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">{t('idp.redirectUri')}</span>
                      <input type="url" class="input input-bordered input-sm font-mono" value={redirectUri()} onInput={(e) => setRedirectUri(e.currentTarget.value)} required />
                    </label>
                    <label class="form-control w-full">
                      <span class="label-text mb-1">Scope</span>
                      <input type="text" class="input input-bordered input-sm font-mono" value={scope()} onInput={(e) => setScope(e.currentTarget.value)} />
                    </label>
                  </>
                }
              >
                <label class="form-control w-full md:col-span-2">
                  <span class="label-text mb-1">IdP Entity ID</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={idpEntityId()} onInput={(e) => setIdpEntityId(e.currentTarget.value)} placeholder="https://idp.example.com/saml/metadata" required />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">SSO URL (HTTP-Redirect)</span>
                  <input type="url" class="input input-bordered input-sm font-mono" value={ssoUrl()} onInput={(e) => setSsoUrl(e.currentTarget.value)} placeholder="https://idp.example.com/saml/sso" required />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">Email Attribute</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={emailAttribute()} onInput={(e) => setEmailAttribute(e.currentTarget.value)} placeholder="email" />
                </label>
                <label class="form-control w-full md:col-span-2">
                  <span class="label-text mb-1">Pinned X.509 Certificate (PEM)</span>
                  <textarea class="textarea textarea-bordered textarea-sm font-mono" rows={4} value={pinnedCert()} onInput={(e) => setPinnedCert(e.currentTarget.value)} placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----" required />
                </label>
              </Show>
            </div>
            <button type="submit" class="btn btn-primary btn-sm self-end" disabled={creating()}>
              {creating() ? t('common.creating') : t('common.create')}
            </button>
          </div>
        </form>
      </Show>

      <div class="space-y-2">
        <For each={idps()}>
          {(idp) => (
            <div class="flex flex-wrap items-center gap-3 rounded-lg border border-base-300 p-3">
              <div class="min-w-0 flex-1">
                <div class="font-medium">{idp.name}</div>
                <div class="text-xs text-base-content/60">
                  id={idp.id} · {t('idp.type')} {idp.provider_type}
                  <Show when={idp.provider_type.toLowerCase() === 'saml'}>
                    {' · '}Metadata: <code class="font-mono">/saml/{idp.id}/metadata</code> · ACS: <code class="font-mono">/saml/{idp.id}/acs</code>
                  </Show>
                </div>
              </div>
              <span class={'badge badge-sm ' + (idp.enabled ? 'badge-success' : 'badge-ghost')}>
                {idp.enabled ? t('common.enabled') : t('common.disabled')}
              </span>
              <button type="button" class="btn btn-ghost btn-xs" onClick={() => onToggleEnabled(idp)}>
                {idp.enabled ? t('common.disable') : t('common.enable')}
              </button>
              <button type="button" class="btn btn-ghost btn-xs text-error" onClick={() => onDelete(idp)}>
                {t('common.delete')}
              </button>
            </div>
          )}
        </For>
        <Show when={!loading() && idps().length === 0}>
          <p class="text-sm text-base-content/50">{t('idp.noProviders')}</p>
        </Show>
        <Show when={loading()}>
          <p class="text-sm text-base-content/50">{t('common.loading')}</p>
        </Show>
      </div>
    </div>
  );
}

export default IdpSettings;
