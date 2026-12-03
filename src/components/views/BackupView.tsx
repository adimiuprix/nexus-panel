import { useState, type FormEvent } from 'react';
import type { BackupArchive, ServerNode } from '../../types/nexus';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import {
  ActionButton,
  BannerAlert,
  DataTable,
  IconActionButton,
  PageHeader,
  PanelCard,
  SelectInput,
  StatusBadge,
  type DataTableColumn,
} from '../ui';

interface BackupViewProps {
  serverId: string;
  servers: ServerNode[];
  backups: BackupArchive[];
  onCreateBackup: (payload: {
    serverId: string;
    backupType: 'Full Server' | 'Website' | 'Database';
    storageLocation: 'Local Storage' | 'S3-Compatible' | 'SFTP Remote';
  }) => Promise<void>;
  onRestoreBackup: (id: string) => Promise<{ message?: string }>;
  onDeleteBackup: (id: string) => Promise<void>;
}

export function BackupView({
  serverId,
  servers,
  backups,
  onCreateBackup,
  onRestoreBackup,
  onDeleteBackup,
}: BackupViewProps) {
  const [backupType, setBackupType] = useState<'Full Server' | 'Website' | 'Database'>('Website');
  const [storageLocation, setStorageLocation] = useState<
    'Local Storage' | 'S3-Compatible' | 'SFTP Remote'
  >('S3-Compatible');
  const [restoreMsg, setRestoreMsg] = useState<string | null>(null);
  const [dangerTarget, setDangerTarget] = useState<{
    mode: 'restore' | 'delete';
    backup: BackupArchive;
  } | null>(null);

  const getServerName = (id: string) => servers.find((s) => s.id === id)?.name ?? id;

  const handleRun = async (e: FormEvent) => {
    e.preventDefault();
    await onCreateBackup({ serverId, backupType, storageLocation });
  };

  const columns: DataTableColumn<BackupArchive>[] = [
    {
      key: 'archive',
      header: 'Archive',
      render: (b) => (
        <>
          <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
            {b.name}
          </div>
          <div className="text-xs font-mono text-slate-500">
            {new Date(b.createdAt).toLocaleString()}
          </div>
        </>
      ),
    },
    {
      key: 'type',
      header: 'Backup Scope',
      cellClassName: 'text-xs text-stone-700 dark:text-[#B8B6B2]',
      render: (b) => b.backupType,
    },
    {
      key: 'storage',
      header: 'Storage',
      cellClassName: 'text-xs text-slate-600 dark:text-slate-300',
      render: (b) => b.storageLocation,
    },
    {
      key: 'size',
      header: 'Size',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs text-slate-800 dark:text-slate-200',
      render: (b) => `${b.sizeGb} GB`,
    },
    {
      key: 'security',
      header: 'Security',
      render: () => <StatusBadge tone="success" label="AES-256 · Verified" />,
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (b) => (
        <div className="inline-flex items-center gap-1.5">
          <ActionButton
            variant="secondary"
            size="xs"
            onClick={() => setDangerTarget({ mode: 'restore', backup: b })}
          >
            Restore
          </ActionButton>
          <IconActionButton
            icon="trash"
            tone="danger"
            label={`Delete backup ${b.name}`}
            onClick={() => setDangerTarget({ mode: 'delete', backup: b })}
          />
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Backup & Disaster Recovery"
        description="Encrypted snapshots with SHA-256 integrity verification across Local, SFTP, and S3-Compatible storage."
      />

      <PanelCard>
        <form
          onSubmit={handleRun}
          className="flex flex-col sm:flex-row sm:items-end gap-4"
        >
          <SelectInput
            id="bkp-type"
            label="Backup Scope"
            wrapperClassName="flex-1"
            value={backupType}
            onChange={(e) =>
              setBackupType(e.target.value as 'Full Server' | 'Website' | 'Database')
            }
            options={[
              { value: 'Website', label: 'Website Files & Vhosts' },
              { value: 'Database', label: 'Database Snapshot' },
              { value: 'Full Server', label: 'Full Server Image' },
            ]}
          />

          <SelectInput
            id="bkp-storage"
            label="Target Storage"
            wrapperClassName="flex-1"
            value={storageLocation}
            onChange={(e) =>
              setStorageLocation(
                e.target.value as 'Local Storage' | 'S3-Compatible' | 'SFTP Remote',
              )
            }
            options={[
              { value: 'S3-Compatible', label: 'S3-Compatible Object Storage' },
              { value: 'SFTP Remote', label: 'SFTP Remote Vault' },
              { value: 'Local Storage', label: 'Local NVMe Storage' },
            ]}
          />

          <ActionButton type="submit" variant="primary" size="md">
            Run Manual Backup
          </ActionButton>
        </form>
      </PanelCard>

      {restoreMsg && <BannerAlert tone="success">{restoreMsg}</BannerAlert>}

      <DataTable
        columns={columns}
        data={backups}
        keyExtractor={(b) => b.id}
        emptyMessage="No backup archives available."
      />

      <ConfirmDangerModal
        open={Boolean(dangerTarget)}
        title={
          dangerTarget?.mode === 'restore'
            ? 'Restore Encrypted Backup'
            : 'Delete Backup Archive'
        }
        targetName={dangerTarget?.backup.name ?? ''}
        serverName={dangerTarget ? getServerName(dangerTarget.backup.serverId) : undefined}
        impactDescription={
          dangerTarget?.mode === 'restore'
            ? 'Restoring this archive overwrites current files or database records on the target server with the snapshot state.'
            : 'Deleting this archive permanently removes it from the configured backup storage.'
        }
        confirmLabel={dangerTarget?.mode === 'restore' ? 'Restore Snapshot' : 'Delete Archive'}
        onCancel={() => setDangerTarget(null)}
        onConfirm={async () => {
          if (!dangerTarget) return;
          if (dangerTarget.mode === 'restore') {
            const res = await onRestoreBackup(dangerTarget.backup.id);
            setRestoreMsg(res.message ?? 'Backup restored.');
          } else {
            await onDeleteBackup(dangerTarget.backup.id);
          }
          setDangerTarget(null);
        }}
      />
    </div>
  );
}
