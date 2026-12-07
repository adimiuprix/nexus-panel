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
    handleCreateCron,
    handleToggleCron,
    handleDeleteCron,
    fetchState,
  } = useNexus();

  return (
    <SystemView
      mode={mode}
      hostname={host.hostname}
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
