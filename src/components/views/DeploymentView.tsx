import { useState, type FormEvent } from 'react';
import type { DeploymentRecord } from '../../types/nexus';
import {
  ActionButton,
  LogViewerPanel,
  PageHeader,
  PanelCard,
  SelectInput,
  StatusBadge,
  TextInput,
} from '../ui';

interface DeploymentViewProps {
  serverId: string;
  serverName: string;
  deployments: DeploymentRecord[];
  onCreateDeployment: (payload: {
    serverId: string;
    appName: string;
    framework: 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python';
    repository: string;
    branch: string;
    buildCommand: string;
    deployCommand: string;
  }) => Promise<{ error?: string }>;
  onTriggerDeploy: (id: string) => Promise<void>;
  onRollback: (id: string) => Promise<void>;
}

export function DeploymentView({
  serverId,
  serverName,
  deployments,
  onCreateDeployment,
  onTriggerDeploy,
  onRollback,
}: DeploymentViewProps) {
  const [showCreate, setShowCreate] = useState(false);
  const [appName, setAppName] = useState('');
  const [framework, setFramework] = useState<'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python'>(
    'Next.js',
  );
  const [repository, setRepository] = useState('');
  const [branch, setBranch] = useState('main');
  const [buildCommand, setBuildCommand] = useState('npm ci && npm run build');
  const [deployCommand, setDeployCommand] = useState('systemctl reload app.service');
  const [selectedLogId, setSelectedLogId] = useState<string | null>(deployments[0]?.id ?? null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const res = await onCreateDeployment({
      serverId,
      appName,
      framework,
      repository,
      branch,
      buildCommand,
      deployCommand,
    });
    if (!res.error) {
      setAppName('');
      setRepository('');
      setShowCreate(false);
    }
  };

  const activeLogDep = deployments.find((d) => d.id === selectedLogId) ?? deployments[0];

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Git & Application Deployment · ${serverName}`}
        description="Automated Git clone, branch builds, environment variables, and instant release rollbacks."
        actions={
          <ActionButton
            variant="primary"
            size="md"
            icon="rocket"
            onClick={() => setShowCreate((p) => !p)}
          >
            New Git Pipeline
          </ActionButton>
        }
      />

      {showCreate && (
        <PanelCard title="Create Git Deployment Pipeline">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <TextInput
                id="dep-app"
                label="Application Name"
                required
                placeholder="customer-portal"
                value={appName}
                onChange={(e) => setAppName(e.target.value)}
              />
              <SelectInput
                id="dep-fw"
                label="Runtime / Framework"
                value={framework}
                onChange={(e) =>
                  setFramework(
                    e.target.value as 'Laravel' | 'Next.js' | 'Node.js' | 'PHP' | 'Python',
                  )
                }
                options={[
                  { value: 'Next.js', label: 'Next.js' },
                  { value: 'Laravel', label: 'Laravel' },
                  { value: 'Node.js', label: 'Node.js' },
                  { value: 'PHP', label: 'PHP Application' },
                  { value: 'Python', label: 'Python Application' },
                ]}
              />
              <TextInput
                id="dep-branch"
                label="Branch"
                mono
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
              />
              <TextInput
                id="dep-repo"
                label="Git Repository URL"
                required
                mono
                placeholder="git@github.com:org/repo.git"
                value={repository}
                onChange={(e) => setRepository(e.target.value)}
                wrapperClassName="sm:col-span-2 lg:col-span-3"
              />
              <TextInput
                id="dep-build"
                label="Build Command"
                mono
                className="text-xs"
                value={buildCommand}
                onChange={(e) => setBuildCommand(e.target.value)}
              />
              <TextInput
                id="dep-cmd"
                label="Deploy / Reload Command"
                mono
                className="text-xs"
                value={deployCommand}
                onChange={(e) => setDeployCommand(e.target.value)}
              />
            </div>
            <div className="flex justify-end gap-2">
              <ActionButton
                variant="secondary"
                size="sm"
                onClick={() => setShowCreate(false)}
              >
                Cancel
              </ActionButton>
              <ActionButton type="submit" variant="primary" size="sm">
                Create &amp; Deploy
              </ActionButton>
            </div>
          </form>
        </PanelCard>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="space-y-3">
          {deployments.map((dep) => (
            <PanelCard key={dep.id} className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <button
                    type="button"
                    onClick={() => setSelectedLogId(dep.id)}
                    className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE] hover:text-[#EA4C18] dark:hover:text-[#FF6D3B] cursor-pointer"
                  >
                    {dep.appName}
                  </button>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                    {dep.framework} · {dep.branch} ({dep.commitHash})
                  </div>
                </div>
                <StatusBadge
                  tone={dep.status === 'succeeded' ? 'success' : 'warning'}
                  label={dep.status}
                />
              </div>

              <div className="text-xs font-mono text-slate-600 dark:text-slate-400 truncate">
                {dep.repository}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <ActionButton
                  variant="primary"
                  size="xs"
                  onClick={() => {
                    setSelectedLogId(dep.id);
                    onTriggerDeploy(dep.id);
                  }}
                >
                  Pull &amp; Deploy
                </ActionButton>
                <ActionButton
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    setSelectedLogId(dep.id);
                    onRollback(dep.id);
                  }}
                >
                  Rollback
                </ActionButton>
                <ActionButton
                  variant="secondary"
                  size="xs"
                  onClick={() => setSelectedLogId(dep.id)}
                >
                  Inspect Logs
                </ActionButton>
              </div>
            </PanelCard>
          ))}
        </div>

        {activeLogDep && (
          <LogViewerPanel
            title={`Deployment Console · ${activeLogDep.appName}`}
            subtitle={<span className="font-mono">Build: {activeLogDep.buildCommand}</span>}
            content={activeLogDep.logLines.join('\n')}
            footer={
              <div>
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                  Environment Variables
                </div>
                <div className="space-y-1.5">
                  {activeLogDep.envVars.map((ev) => (
                    <div
                      key={ev.key}
                      className="flex items-center justify-between text-xs font-mono border-b border-slate-100 dark:border-slate-800 pb-1"
                    >
                      <span className="text-slate-700 dark:text-slate-300">{ev.key}</span>
                      <span className="text-slate-500 dark:text-slate-400">{ev.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            }
          />
        )}
      </div>
    </div>
  );
}
