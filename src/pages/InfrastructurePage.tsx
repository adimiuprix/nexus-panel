import { InfrastructureView } from '../components/views/InfrastructureView';
import { useNexus } from '../context/NexusContext';

interface InfrastructurePageProps {
  mode: 'servers' | 'server-groups' | 'monitoring' | 'notifications';
}

export default function InfrastructurePage({ mode }: InfrastructurePageProps) {
  const {
    state,
    selectedServer,
    telemetrySeries,
    range,
    setRange,
    setSelectedServerId,
    handleAddServer,
    handleEnrollServer,
    handleHealthCheck,
    handleToggleServerConnection,
    handleRemoveServer,
    handleAckAlert,
  } = useNexus();

  return (
    <InfrastructureView
      mode={mode}
      servers={state.servers}
      selectedServer={selectedServer}
      telemetrySeries={telemetrySeries}
      range={range}
      onRangeChange={setRange}
      services={state.services}
      alerts={state.alerts}
      onSelectServer={setSelectedServerId}
      onAddServer={handleAddServer}
      onEnrollServer={handleEnrollServer}
      onHealthCheck={handleHealthCheck}
      onToggleConnection={handleToggleServerConnection}
      onRemoveServer={handleRemoveServer}
      onAckAlert={handleAckAlert}
    />
  );
}
