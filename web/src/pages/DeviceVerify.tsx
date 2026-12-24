import { useSearchParams } from '@solidjs/router';
import { Show, createSignal } from 'solid-js';

import { getAuthToken } from '#ui/api';
import { useI18n } from '#ui/i18n';

function DeviceVerify() {
  const { t } = useI18n();
  const [searchParams] = useSearchParams();
  const initialCode = Array.isArray(searchParams.user_code)
    ? searchParams.user_code[0] ?? ''
    : searchParams.user_code ?? '';
  const [userCode, setUserCode] = createSignal(initialCode);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [result, setResult] = createSignal<'approved' | 'denied' | null>(null);

  const submit = async (approve: boolean) => {
    const code = userCode().trim();
    if (!code) {
      setError(t('device.codeRequired'));
      return;
    }
    const token = getAuthToken();
    if (!token) {
      setError(t('device.loginRequired'));
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const body = new URLSearchParams({
        user_code: code,
        approve: approve ? 'true' : 'false',
      });
      const res = await fetch('/oauth/device', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: `Bearer ${token}`,
        },
        body: body.toString(),
      });
      const data = (await res.json().catch(() => ({}))) as { error_description?: string; msg?: string };
      if (!res.ok) {
        setError(data.error_description || data.msg || t('common.requestFailed'));
        return;
      }
      setResult(approve ? 'approved' : 'denied');
    } catch (err) {
      setError(err instanceof Error ? err.message : t('common.requestFailed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="card bg-base-100 shadow-xl">
      <div class="card-body space-y-4">
        <h2 class="card-title text-2xl">{t('device.title')}</h2>
        <p class="text-sm text-base-content/60">{t('device.subtitle')}</p>

        <Show when={error()}>
          {(msg) => (
            <div role="alert" class="alert alert-error py-2 text-sm">
              {msg()}
            </div>
          )}
        </Show>

        <Show when={result()}>
          {(r) => (
            <div role="status" class={'alert py-2 text-sm ' + (r() === 'approved' ? 'alert-success' : 'alert-info')}>
              {r() === 'approved' ? t('device.approved') : t('device.denied')}
            </div>
          )}
        </Show>

        <label class="form-control w-full">
          <span class="label-text mb-1">{t('device.userCode')}</span>
          <input
            type="text"
            class="input input-bordered w-full font-mono uppercase"
            placeholder="ABCD-1234"
            value={userCode()}
            onInput={(e) => setUserCode(e.currentTarget.value)}
          />
        </label>

        <div class="flex gap-2">
          <button
            type="button"
            class="btn btn-primary flex-1"
            disabled={busy()}
            onClick={() => void submit(true)}
          >
            {t('device.approve')}
          </button>
          <button
            type="button"
            class="btn btn-outline flex-1"
            disabled={busy()}
            onClick={() => void submit(false)}
          >
            {t('device.deny')}
          </button>
        </div>
      </div>
    </div>
  );
}

export default DeviceVerify;
