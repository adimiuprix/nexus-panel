import { SystemView } from '../components/views/SystemView';
import { useNexus } from '../context/NexusContext';

interface SystemPageProps {
  mode: 'services' | 'cron' | 'terminal';
}

export default function SystemPage({ mode }: SystemPageProps) {
  const {
    state,
    host,
    handleServiceAction,
    handleCreateService,
    handleDeleteService,
    handleCreateCron,
    handleToggleCron,
    handleDeleteCron,
    fetchState,
  } = useNexus();

  return (
    <SystemView
      mode={mode}
      hostname={host.hostname}
      initSystem={state.initSystem}
      services={state.services}
      cronJobs={state.cronJobs}
      cronDaemonInstalled={state.cronDaemonInstalled}
      cronDaemonRunning={state.cronDaemonRunning}
      onServiceAction={handleServiceAction}
      onCreateService={handleCreateService}
      onDeleteService={handleDeleteService}
      onRefreshServices={fetchState}
      onCreateCron={handleCreateCron}
      onToggleCron={handleToggleCron}
      onDeleteCron={handleDeleteCron}
      onCommandExecuted={fetchState}
    />
  );
}
