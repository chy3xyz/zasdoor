import { For, Show, createSignal, onMount } from 'solid-js';

import {
  createScimToken,
  listScimTokens,
  revokeScimToken,
  toApiError,
  type ScimTokenItem,
} from '#ui/api';
import { useToast } from '#ui/components';
import { useI18n } from '#ui/i18n';
import { formatDateTime } from '#ui/utils';

function ScimTokens() {
  const { t } = useI18n();
  const toast = useToast();
  const [tokens, setTokens] = createSignal<ScimTokenItem[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [creating, setCreating] = createSignal(false);
  const [mintedToken, setMintedToken] = createSignal<string | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      setTokens(await listScimTokens());
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setLoading(false);
    }
  };

  onMount(() => {
    void load();
  });

  const onCreate = async () => {
    if (creating()) return;
    setCreating(true);
    try {
      const res = await createScimToken();
      setMintedToken(res.token);
      toast.show(t('scim.created'), 'success');
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setCreating(false);
    }
  };

  const onRevoke = async (item: ScimTokenItem) => {
    if (!window.confirm(t('common.confirmDelete').replace('{name}', `SCIM Token #${item.id}`))) return;
    try {
      await revokeScimToken(item.id);
      toast.show(t('scim.revoked'), 'success');
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  const onCopy = async () => {
    const val = mintedToken();
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      toast.show(t('scim.copied'), 'success');
    } catch {
      toast.show(t('common.requestFailed'), 'error');
    }
  };

  return (
    <div class="space-y-4">
      <div class="flex items-start justify-between">
        <div>
          <h2 class="text-xl font-semibold">{t('scim.title')}</h2>
          <p class="text-sm text-base-content/60">{t('scim.subtitle')}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" disabled={creating()} onClick={onCreate}>
          {creating() ? t('common.creating') : t('scim.create')}
        </button>
      </div>

      <Show when={mintedToken()}>
        {(tok) => (
          <div role="alert" class="alert alert-warning flex flex-wrap items-center justify-between gap-2">
            <div class="min-w-0 flex-1">
              <div class="text-sm font-semibold">{t('scim.onceNotice')}</div>
              <code class="mt-1 block break-all font-mono text-xs">{tok()}</code>
            </div>
            <div class="flex gap-2">
              <button type="button" class="btn btn-sm" onClick={onCopy}>
                {t('scim.copy')}
              </button>
              <button type="button" class="btn btn-ghost btn-sm" onClick={() => setMintedToken(null)}>
                {t('common.close')}
              </button>
            </div>
          </div>
        )}
      </Show>

      <div class="overflow-x-auto rounded-lg border border-base-300 bg-base-100">
        <table class="table table-sm">
          <thead>
            <tr>
              <th>{t('common.id')}</th>
              <th>{t('common.tenant')}</th>
              <th>{t('common.status')}</th>
              <th>{t('common.createdAt')}</th>
              <th class="text-right">{t('common.actions')}</th>
            </tr>
          </thead>
          <tbody>
            <For each={tokens()}>
              {(item) => (
                <tr>
                  <td class="font-mono">#{item.id}</td>
                  <td>{item.tenant_id}</td>
                  <td>
                    <span class={'badge badge-sm ' + (item.enabled ? 'badge-success' : 'badge-ghost')}>
                      {item.enabled ? t('common.enabled') : t('common.disabled')}
                    </span>
                  </td>
                  <td class="text-xs text-base-content/70">{formatDateTime(item.created_at)}</td>
                  <td class="text-right">
                    <Show when={item.enabled}>
                      <button type="button" class="btn btn-ghost btn-xs text-error" onClick={() => onRevoke(item)}>
                        {t('scim.revoke')}
                      </button>
                    </Show>
                  </td>
                </tr>
              )}
            </For>
            <Show when={!loading() && tokens().length === 0}>
              <tr>
                <td colspan={5} class="py-6 text-center text-sm text-base-content/50">
                  {t('common.emptyData')}
                </td>
              </tr>
            </Show>
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default ScimTokens;
