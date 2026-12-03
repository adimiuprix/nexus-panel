import { useState, type FormEvent } from 'react';
import type { DatabaseInstance, DatabaseUser, ServerNode } from '../../types/nexus';
import { ConfirmDangerModal } from '../ConfirmDangerModal';
import {
  ActionButton,
  CopyableSnippet,
  DataTable,
  IconActionButton,
  PageHeader,
  PanelCard,
  SelectInput,
  TextInput,
  type DataTableColumn,
} from '../ui';

interface DatabaseViewProps {
  databases: DatabaseInstance[];
  databaseUsers: DatabaseUser[];
  servers: ServerNode[];
  selectedServerId: string;
  onCreateDatabase: (payload: {
    serverId: string;
    name: string;
    engine: 'MySQL' | 'MariaDB' | 'PostgreSQL';
    username: string;
    password: string;
  }) => Promise<{ error?: string }>;
  onBackupDatabase: (id: string) => Promise<void>;
  onDeleteDatabase: (id: string) => Promise<void>;
}

export function DatabaseView({
  databases,
  databaseUsers,
  servers,
  selectedServerId,
  onCreateDatabase,
  onBackupDatabase,
  onDeleteDatabase,
}: DatabaseViewProps) {
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [engine, setEngine] = useState<'PostgreSQL' | 'MariaDB' | 'MySQL'>('PostgreSQL');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [infoDb, setInfoDb] = useState<DatabaseInstance | null>(null);
  const [dangerDb, setDangerDb] = useState<DatabaseInstance | null>(null);

  const getServerName = (id: string) => servers.find((s) => s.id === id)?.name ?? id;

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const res = await onCreateDatabase({
      serverId: selectedServerId,
      name,
      engine,
      username,
      password,
    });
    if (res.error) {
      setFormError(res.error);
      return;
    }
    setName('');
    setUsername('');
    setPassword('');
    setShowCreate(false);
  };

  const columns: DataTableColumn<DatabaseInstance>[] = [
    {
      key: 'name',
      header: 'Database',
      render: (db) => (
        <>
          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
            {db.name}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
            {db.charset} · {db.tablesCount} tables
          </div>
        </>
      ),
    },
    {
      key: 'engine',
      header: 'Engine',
      cellClassName: 'text-xs text-slate-700 dark:text-slate-300',
      render: (db) => `${db.engine} ${db.version}`,
    },
    {
      key: 'size',
      header: 'Size',
      align: 'right',
      cellClassName: 'font-mono tabular-nums text-xs text-slate-800 dark:text-slate-200',
      render: (db) =>
        db.sizeMb >= 1024 ? `${(db.sizeMb / 1024).toFixed(2)} GB` : `${db.sizeMb} MB`,
    },
    {
      key: 'backup',
      header: 'Last Backup',
      cellClassName: 'text-xs font-mono text-slate-500 dark:text-slate-400',
      render: (db) => (db.lastBackupAt ? new Date(db.lastBackupAt).toLocaleString() : 'Never'),
    },
    {
      key: 'actions',
      header: 'Actions',
      align: 'right',
      render: (db) => (
        <div className="inline-flex items-center gap-1.5">
          <ActionButton variant="secondary" size="xs" onClick={() => setInfoDb(db)}>
            Connection
          </ActionButton>
          <ActionButton variant="secondary" size="xs" onClick={() => onBackupDatabase(db.id)}>
            Backup
          </ActionButton>
          <IconActionButton
            icon="trash"
            tone="danger"
            label={`Delete ${db.name}`}
            onClick={() => setDangerDb(db)}
          />
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Database Management"
        description="Provision MySQL, MariaDB, and PostgreSQL databases with hashed credentials and encrypted backups."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon="plus"
            onClick={() => setShowCreate((p) => !p)}
          >
            Create Database
          </ActionButton>
        }
      />

      {showCreate && (
        <PanelCard title="New Database & Scoped User">
          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <TextInput
                id="db-name"
                label="Database Name"
                required
                mono
                placeholder="billing_prod"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <SelectInput
                id="db-engine"
                label="Engine"
                value={engine}
                onChange={(e) =>
                  setEngine(e.target.value as 'PostgreSQL' | 'MariaDB' | 'MySQL')
                }
                options={[
                  { value: 'PostgreSQL', label: 'PostgreSQL 16' },
                  { value: 'MariaDB', label: 'MariaDB 11.4' },
                  { value: 'MySQL', label: 'MySQL 8.0' },
                ]}
              />
              <TextInput
                id="db-user"
                label="User Account"
                required
                mono
                placeholder="svc_billing"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
              <TextInput
                id="db-pass"
                label="Password (min 8 chars, hashed)"
                type="password"
                required
                minLength={8}
                placeholder="••••••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {formError && <p className="text-xs text-red-600 dark:text-red-400">{formError}</p>}
            <div className="flex justify-end gap-2">
              <ActionButton
                variant="secondary"
                size="sm"
                onClick={() => setShowCreate(false)}
              >
                Cancel
              </ActionButton>
              <ActionButton type="submit" variant="primary" size="sm">
                Create Database
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      <DataTable
        columns={columns}
        data={databases}
        keyExtractor={(db) => db.id}
        emptyMessage="No databases provisioned yet."
      />

      {infoDb && (
        <PanelCard
          title={`Connection Endpoint · ${infoDb.name}`}
          headerAction={
            <ActionButton variant="ghost" size="xs" onClick={() => setInfoDb(null)}>
              Close
            </ActionButton>
          }
          className="space-y-2"
        >
          <CopyableSnippet
            code={
              infoDb.engine === 'PostgreSQL'
                ? `postgresql://<user>:<password>@${infoDb.host}:${infoDb.port}/${infoDb.name}?sslmode=require`
                : `mysql://<user>:<password>@${infoDb.host}:${infoDb.port}/${infoDb.name}`
            }
          />
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Passwords are stored strictly as cryptographic hashes and are never displayed in plaintext.
          </p>
        </PanelCard>
      )}

      <PanelCard title="Database Users & Privilege Matrix">
        <div className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
          {databaseUsers.map((u) => (
            <div
              key={u.id}
              className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
            >
              <div>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {u.username}
                </span>
                <span className="text-slate-400 mx-1.5">@</span>
                <span className="font-mono text-slate-600 dark:text-slate-300">
                  {u.hostScope}
                </span>
                <span className="text-slate-400 mx-1.5">·</span>
                <span className="text-slate-600 dark:text-slate-400">{u.engine}</span>
              </div>
              <div className="font-mono text-slate-600 dark:text-slate-300">
                DBs: {u.databases.join(', ')} · Grants: {u.privileges.join(', ')}
              </div>
            </div>
          ))}
        </div>
      </PanelCard>

      <ConfirmDangerModal
        open={Boolean(dangerDb)}
        title="Drop Database Instance"
        targetName={dangerDb?.name ?? ''}
        serverName={dangerDb ? getServerName(dangerDb.serverId) : undefined}
        impactDescription="Dropping this database permanently destroys all tables, schemas, and rows. Verify that a verified encrypted backup exists before continuing."
        confirmWord={dangerDb?.name}
        confirmLabel="Drop Database"
        onCancel={() => setDangerDb(null)}
        onConfirm={async () => {
          if (!dangerDb) return;
          await onDeleteDatabase(dangerDb.id);
          setDangerDb(null);
        }}
      />
    </div>
  );
}
