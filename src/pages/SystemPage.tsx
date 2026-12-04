import { SystemView } from '../components/views/SystemView';
import { useNexus } from '../context/NexusContext';

interface SystemPageProps {
  mode: 'services' | 'cron' | 'terminal';
}

export default function SystemPage({ mode }: SystemPageProps) {
  const {
    state,
    selectedServer,
    handleServiceAction,
    handleCreateCron,
    handleToggleCron,
    handleDeleteCron,
    fetchState,
  } = useNexus();

  return (
    <SystemView
      mode={mode}
      serverId={selectedServer.id}
      serverName={selectedServer.name}
      services={state.services}
      cronJobs={state.cronJobs}
      onServiceAction={handleServiceAction}
      onCreateCron={handleCreateCron}
      onToggleCron={handleToggleCron}
      onDeleteCron={handleDeleteCron}
      onCommandExecuted={fetchState}
    />
  );
}
