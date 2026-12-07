import { Show, createEffect, createSignal } from 'solid-js';
import { useToast } from '#ui/components';

import {
  createInstance,
  deleteInstance,
  listInstances,
  toApiError,
  updateInstance,
  type InstanceItem,
} from '#ui/api';
import DataTable, { type Column } from '#ui/components/DataTable';
import { useI18n } from '#ui/i18n';
import { usePaged } from '#ui/hooks/usePaged';
import { formatDateTime } from '#ui/utils';

const PAGE_SIZE = 20;

/** Pretty-print a stored JSON config for display; fall back to the raw string. */
function prettyConfig(raw: string): string {
  if (!raw) return '';
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function Instances() {
  const { t } = useI18n();
  const toast = useToast();
  const paged = usePaged<InstanceItem>((page, pageSize) => listInstances(page, pageSize), PAGE_SIZE);

  const [modalOpen, setModalOpen] = createSignal(false);
  const [editing, setEditing] = createSignal<InstanceItem | null>(null);
  const [name, setName] = createSignal('');
  const [displayName, setDisplayName] = createSignal('');
  const [globalDomain, setGlobalDomain] = createSignal('');
  const [active, setActive] = createSignal(true);
  const [configJson, setConfigJson] = createSignal('{}');
  const [signingKeyRef, setSigningKeyRef] = createSignal('');
  const [submitting, setSubmitting] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [success, setSuccess] = createSignal<string | null>(null);

  const fillForm = (instance: InstanceItem | null) => {
    setName(instance?.name ?? '');
    setDisplayName(instance?.display_name ?? '');
    setGlobalDomain(instance?.global_domain ?? '');
    setActive(instance?.active ?? true);
    setConfigJson(instance ? prettyConfig(instance.config_json) || '{}' : '{}');
    setSigningKeyRef(instance?.signing_key_ref ?? '');
    setError(null);
  };

  const openCreate = () => {
    setEditing(null);
    fillForm(null);
    setModalOpen(true);
  };

  const openEdit = (instance: InstanceItem) => {
    setEditing(instance);
    fillForm(instance);
    setModalOpen(true);
  };

  const closeModal = () => {
    if (submitting()) return;
    setModalOpen(false);
  };

  /** Reformat the raw textarea content without changing its meaning. */
  const formatConfig = () => {
    try {
      setConfigJson(JSON.stringify(JSON.parse(configJson()), null, 2));
      setError(null);
    } catch {
      setError(t('instances.invalidJson'));
    }
  };

  const onSubmit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (submitting()) return;

    let config: unknown;
    try {
      config = JSON.parse(configJson());
    } catch {
      setError(t('instances.invalidJson'));
      return;
    }
    const configText = JSON.stringify(config);

    setSubmitting(true);
    setError(null);
    setSuccess(null);
    try {
      const current = editing();
      if (current) {
        await updateInstance(current.id, {
          display_name: displayName().trim(),
          global_domain: globalDomain().trim(),
          config_json: configText,
          signing_key_ref: signingKeyRef().trim(),
          active: active(),
        });
        setSuccess(t('instances.updated'));
      } else {
        await createInstance({
          name: name().trim(),
          display_name: displayName().trim(),
          global_domain: globalDomain().trim(),
          config_json: configText,
          signing_key_ref: signingKeyRef().trim(),
        });
        setSuccess(t('instances.created'));
      }
      setModalOpen(false);
      void paged.reload(current ? undefined : 1);
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (instance: InstanceItem) => {
    if (!window.confirm(t('instances.confirmDelete', { name: instance.name }))) return;
    try {
      await deleteInstance(instance.id);
      setSuccess(t('instances.deleted'));
      void paged.reload();
    } catch (err) {
      toast.show(toApiError(err).message, 'error');
    }
  };

  const columns: Column<InstanceItem>[] = [
    { key: 'id', title: t('common.id'), render: (i) => <span class="font-mono text-xs">{i.id}</span> },
    { key: 'name', title: t('common.name'), render: (i) => <span class="font-medium">{i.name}</span> },
    { key: 'display_name', title: t('instances.displayName'), render: (i) => <span class="text-sm">{i.display_name || '-'}</span> },
    { key: 'global_domain', title: t('instances.globalDomain'), render: (i) => <span class="font-mono text-xs">{i.global_domain || '-'}</span> },
    {
      key: 'active',
      title: t('common.status'),
      render: (i) => (
        <span class={'badge badge-sm ' + (i.active ? 'badge-success' : 'badge-outline')}>
          {i.active ? t('common.enabled') : t('common.disabled')}
        </span>
      ),
    },
    {
      key: 'config_json',
      title: t('instances.configJson'),
      render: (i) => (
        <pre class="max-h-20 max-w-xs overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-base-content/70">
          {prettyConfig(i.config_json) || '-'}
        </pre>
      ),
    },
    { key: 'signing_key_ref', title: t('instances.signingKeyRef'), render: (i) => <span class="font-mono text-xs">{i.signing_key_ref || '-'}</span> },
    { key: 'created_at', title: t('common.createdAt'), render: (i) => <span class="text-sm text-base-content/70">{formatDateTime(i.created_at)}</span> },
  ];

  return (
    <div class="space-y-4">
      <div class="flex items-start justify-between">
        <div>
          <h2 class="text-xl font-semibold">{t('instances.title')}</h2>
          <p class="text-sm text-base-content/60">{t('instances.subtitle')}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" onClick={openCreate}>
          {t('instances.new')}
        </button>
      </div>

      <Show when={success()}>
        <div role="alert" class="alert alert-success py-2 text-sm">{success()}</div>
      </Show>

      <DataTable
        columns={columns}
        rows={paged.items()}
        rowKey={(i) => i.id}
        total={paged.total()}
        page={paged.page()}
        totalPages={paged.totalPages()}
        loading={paged.loading()}
        error={paged.error()}
        emptyText={t('instances.empty')}
        onPageChange={(page) => void paged.reload(page)}
        actions={(instance) => (
          <div class="flex gap-1">
            <button type="button" class="btn btn-ghost btn-xs" onClick={() => openEdit(instance)}>
              {t('common.edit')}
            </button>
            <button type="button" class="btn btn-ghost btn-xs text-error" onClick={() => void onDelete(instance)}>
              {t('common.delete')}
            </button>
          </div>
        )}
      />

      <Show when={modalOpen()}>
        <div class="modal modal-open">
          <div class="modal-box max-w-2xl">
            <h3 class="text-lg font-bold">
              {editing() ? t('instances.editTitle', { name: editing()!.name }) : t('instances.createTitle')}
            </h3>

            <form onSubmit={onSubmit} class="mt-4 space-y-4">
              <label class="form-control w-full">
                <span class="label-text mb-1">{t('common.name')}</span>
                <input
                  type="text"
                  class="input input-bordered w-full"
                  value={name()}
                  onInput={(e) => setName(e.currentTarget.value)}
                  disabled={!!editing()}
                  required
                />
                <Show when={editing()}>
                  <span class="label-text-alt mt-1 text-base-content/50">{t('instances.nameReadonly')}</span>
                </Show>
              </label>

              <div class="grid gap-4 md:grid-cols-2">
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('instances.displayName')}</span>
                  <input
                    type="text"
                    class="input input-bordered w-full"
                    value={displayName()}
                    onInput={(e) => setDisplayName(e.currentTarget.value)}
                  />
                </label>
                <label class="form-control w-full">
                  <span class="label-text mb-1">{t('instances.globalDomain')}</span>
                  <input
                    type="text"
                    class="input input-bordered w-full font-mono"
                    placeholder="https://example.com"
                    value={globalDomain()}
                    onInput={(e) => setGlobalDomain(e.currentTarget.value)}
                  />
                </label>
              </div>

              <label class="form-control w-full">
                <span class="label-text mb-1">{t('instances.signingKeyRef')}</span>
                <input
                  type="text"
                  class="input input-bordered w-full font-mono"
                  value={signingKeyRef()}
                  onInput={(e) => setSigningKeyRef(e.currentTarget.value)}
                />
              </label>

              <label class="form-control w-full">
                <span class="label-text mb-1">{t('instances.configJson')}</span>
                <textarea
                  class="textarea textarea-bordered w-full font-mono text-xs"
                  rows={10}
                  value={configJson()}
                  onInput={(e) => setConfigJson(e.currentTarget.value)}
                  required
                />
                <span class="label-text-alt mt-1 text-base-content/50">{t('instances.configJsonHint')}</span>
              </label>

              <div class="flex items-center justify-between gap-3">
                <label class="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    class="toggle toggle-sm"
                    checked={active()}
                    onChange={(e) => setActive(e.currentTarget.checked)}
                  />
                  <span class="label-text">{t('common.enabled')}</span>
                </label>
                <button type="button" class="btn btn-ghost btn-sm" onClick={formatConfig}>
                  {t('instances.formatJson')}
                </button>
              </div>

              <Show when={error()}>
                <div role="alert" class="alert alert-error py-2 text-sm">{error()}</div>
              </Show>

              <div class="modal-action">
                <button type="button" class="btn" onClick={closeModal} disabled={submitting()}>
                  {t('common.cancel')}
                </button>
                <button type="submit" class="btn btn-primary" disabled={submitting()}>
                  {submitting() ? t('common.saving') : t('common.save')}
                </button>
              </div>
            </form>
          </div>
        </div>
      </Show>
    </div>
  );
}

export default Instances;
