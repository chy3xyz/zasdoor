import { For, Show, createSignal, onMount } from 'solid-js';

import {
  createAuthzPolicy,
  deleteAuthzPolicy,
  listAuthzDecisions,
  listAuthzPolicies,
  toApiError,
  updateAuthzPolicy,
  type AuthzDecisionItem,
  type AuthzPolicyItem,
} from '#ui/api';
import { useToast } from '#ui/components';
import { useI18n } from '#ui/i18n';
import { formatDateTime } from '#ui/utils';

function AuthzPolicies() {
  const { t } = useI18n();
  const toast = useToast();
  const [tab, setTab] = createSignal<'policies' | 'decisions'>('policies');
  const [policies, setPolicies] = createSignal<AuthzPolicyItem[]>([]);
  const [decisions, setDecisions] = createSignal<AuthzDecisionItem[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [showForm, setShowForm] = createSignal(false);
  const [saving, setSaving] = createSignal(false);

  const [name, setName] = createSignal('');
  const [effect, setEffect] = createSignal<'allow' | 'deny'>('allow');
  const [subject, setSubject] = createSignal('*');
  const [resource, setResource] = createSignal('*');
  const [action, setAction] = createSignal('*');
  const [priority, setPriority] = createSignal('0');
  const [condition, setCondition] = createSignal('');

  const load = async () => {
    setLoading(true);
    try {
      const [p, d] = await Promise.all([listAuthzPolicies(), listAuthzDecisions()]);
      setPolicies(p);
      setDecisions(d);
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setLoading(false);
    }
  };

  onMount(() => {
    void load();
  });

  const onCreate = async (e: SubmitEvent) => {
    e.preventDefault();
    if (saving()) return;
    setSaving(true);
    try {
      await createAuthzPolicy({
        name: name().trim(),
        effect: effect(),
        subject: subject().trim() || '*',
        resource: resource().trim() || '*',
        action: action().trim() || '*',
        condition: condition().trim(),
        priority: Number.parseInt(priority(), 10) || 0,
        enabled: true,
      });
      toast.show(t('authz.created'), 'success');
      setName('');
      setCondition('');
      setShowForm(false);
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    } finally {
      setSaving(false);
    }
  };

  const onToggle = async (p: AuthzPolicyItem) => {
    try {
      await updateAuthzPolicy(p.id, { enabled: !p.enabled });
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  const onDelete = async (p: AuthzPolicyItem) => {
    if (!window.confirm(t('common.confirmDelete').replace('{name}', p.name))) return;
    try {
      await deleteAuthzPolicy(p.id);
      await load();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  return (
    <div class="space-y-4">
      <div class="flex items-start justify-between">
        <div>
          <h2 class="text-xl font-semibold">{t('authz.title')}</h2>
          <p class="text-sm text-base-content/60">{t('authz.subtitle')}</p>
        </div>
        <div class="flex gap-2">
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => void load()}>
            {t('common.refresh')}
          </button>
          <Show when={tab() === 'policies'}>
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setShowForm(!showForm())}>
              {showForm() ? t('common.cancel') : t('authz.newPolicy')}
            </button>
          </Show>
        </div>
      </div>

      <div role="tablist" class="tabs tabs-bordered">
        <button
          type="button"
          role="tab"
          class={'tab ' + (tab() === 'policies' ? 'tab-active' : '')}
          onClick={() => setTab('policies')}
        >
          {t('authz.tabPolicies')} ({policies().length})
        </button>
        <button
          type="button"
          role="tab"
          class={'tab ' + (tab() === 'decisions' ? 'tab-active' : '')}
          onClick={() => setTab('decisions')}
        >
          {t('authz.tabDecisions')} ({decisions().length})
        </button>
      </div>

      <Show when={tab() === 'policies'}>
        <Show when={showForm()}>
          <form onSubmit={onCreate} class="card bg-base-100 shadow-sm">
            <div class="card-body gap-3">
              <div class="grid gap-3 md:grid-cols-3">
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('common.name')}</span>
                  <input type="text" class="input input-bordered input-sm" value={name()} onInput={(e) => setName(e.currentTarget.value)} required />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('authz.effect')}</span>
                  <select class="select select-bordered select-sm" value={effect()} onChange={(e) => setEffect(e.currentTarget.value as 'allow' | 'deny')}>
                    <option value="allow">allow</option>
                    <option value="deny">deny</option>
                  </select>
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('authz.priority')}</span>
                  <input type="number" class="input input-bordered input-sm" value={priority()} onInput={(e) => setPriority(e.currentTarget.value)} />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('authz.subject')}</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={subject()} onInput={(e) => setSubject(e.currentTarget.value)} required />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('authz.resource')}</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={resource()} onInput={(e) => setResource(e.currentTarget.value)} required />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('authz.action')}</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={action()} onInput={(e) => setAction(e.currentTarget.value)} required />
                </label>
                <label class="form-control w-full md:col-span-3">
                  <span class="label-text mb-1">{t('authz.condition')} ({t('common.optional')})</span>
                  <input type="text" class="input input-bordered input-sm font-mono" value={condition()} onInput={(e) => setCondition(e.currentTarget.value)} placeholder='{"project_id": 1}' />
                </label>
              </div>
              <button type="submit" class="btn btn-primary btn-sm self-end" disabled={saving()}>
                {saving() ? t('common.creating') : t('common.create')}
              </button>
            </div>
          </form>
        </Show>

        <div class="overflow-x-auto rounded-lg border border-base-300 bg-base-100">
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{t('common.name')}</th>
                <th>{t('authz.effect')}</th>
                <th>{t('authz.subject')}</th>
                <th>{t('authz.resource')}</th>
                <th>{t('authz.action')}</th>
                <th>{t('authz.priority')}</th>
                <th>{t('common.status')}</th>
                <th class="text-right">{t('common.actions')}</th>
              </tr>
            </thead>
            <tbody>
              <For each={policies()}>
                {(p) => (
                  <tr>
                    <td class="font-medium">{p.name}</td>
                    <td>
                      <span class={'badge badge-sm ' + (p.effect === 'deny' ? 'badge-error' : 'badge-success')}>
                        {p.effect}
                      </span>
                    </td>
                    <td class="font-mono text-xs">{p.subject}</td>
                    <td class="font-mono text-xs">{p.resource}</td>
                    <td class="font-mono text-xs">{p.action}</td>
                    <td>{p.priority}</td>
                    <td>
                      <span class={'badge badge-sm ' + (p.enabled ? 'badge-success' : 'badge-ghost')}>
                        {p.enabled ? t('common.enabled') : t('common.disabled')}
                      </span>
                    </td>
                    <td class="text-right">
                      <button type="button" class="btn btn-ghost btn-xs" onClick={() => onToggle(p)}>
                        {p.enabled ? t('common.disable') : t('common.enable')}
                      </button>
                      <button type="button" class="btn btn-ghost btn-xs text-error" onClick={() => onDelete(p)}>
                        {t('common.delete')}
                      </button>
                    </td>
                  </tr>
                )}
              </For>
              <Show when={!loading() && policies().length === 0}>
                <tr>
                  <td colspan={8} class="py-6 text-center text-sm text-base-content/50">
                    {t('common.emptyData')}
                  </td>
                </tr>
              </Show>
            </tbody>
          </table>
        </div>
      </Show>

      <Show when={tab() === 'decisions'}>
        <div class="overflow-x-auto rounded-lg border border-base-300 bg-base-100">
          <table class="table table-sm">
            <thead>
              <tr>
                <th>{t('common.time')}</th>
                <th>{t('common.user')}</th>
                <th>{t('authz.resource')}</th>
                <th>{t('authz.action')}</th>
                <th>{t('authz.decision')}</th>
                <th>{t('authz.source')}</th>
              </tr>
            </thead>
            <tbody>
              <For each={decisions()}>
                {(d) => (
                  <tr>
                    <td class="text-xs text-base-content/70">{formatDateTime(d.created_at)}</td>
                    <td class="font-mono text-xs">#{d.subject_id}</td>
                    <td class="font-mono text-xs">{d.resource}</td>
                    <td class="font-mono text-xs">{d.action}</td>
                    <td>
                      <span class={'badge badge-sm ' + (d.decision === 'allow' ? 'badge-success' : 'badge-error')}>
                        {d.decision}
                      </span>
                    </td>
                    <td class="font-mono text-xs">{d.source}</td>
                  </tr>
                )}
              </For>
              <Show when={!loading() && decisions().length === 0}>
                <tr>
                  <td colspan={6} class="py-6 text-center text-sm text-base-content/50">
                    {t('common.emptyData')}
                  </td>
                </tr>
              </Show>
            </tbody>
          </table>
        </div>
      </Show>
    </div>
  );
}

export default AuthzPolicies;
