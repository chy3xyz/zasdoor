import { A, useSearchParams } from '@solidjs/router';
import { createSignal, onMount, Show } from 'solid-js';

import { ROUTE_PATH } from '#ui/constants';
import { useAuth } from '#ui/hooks';
import { useI18n } from '#ui/i18n';

function SamlComplete() {
  const { t } = useI18n();
  const [, actions] = useAuth();
  const [searchParams] = useSearchParams();
  const [error, setError] = createSignal<string | null>(null);

  onMount(async () => {
    const raw = searchParams.ticket;
    const ticket = Array.isArray(raw) ? raw[0] : raw;
    if (!ticket) {
      setError(t('auth.saml.missingTicket'));
      return;
    }
    // Strip the one-time ticket from the browser address bar immediately.
    window.history.replaceState({}, '', ROUTE_PATH.samlComplete);
    try {
      await actions.samlLogin(ticket);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('auth.saml.failed'));
    }
  });

  return (
    <div class="card bg-base-100 shadow-xl">
      <div class="card-body">
        <h2 class="card-title text-2xl">{t('auth.saml.title')}</h2>
        <Show
          when={error()}
          fallback={<p class="text-sm text-base-content/60">{t('auth.saml.exchanging')}</p>}
        >
          {(msg) => (
            <div class="space-y-4">
              <div role="alert" class="alert alert-error py-2 text-sm">
                {msg()}
              </div>
              <A href={ROUTE_PATH.signIn} class="btn btn-primary w-full">
                {t('auth.saml.backToSignIn')}
              </A>
            </div>
          )}
        </Show>
      </div>
    </div>
  );
}

export default SamlComplete;
