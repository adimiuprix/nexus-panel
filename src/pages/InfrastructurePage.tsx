import { InfrastructureView } from '../components/views/InfrastructureView';
import { useNexus } from '../context/NexusContext';

interface InfrastructurePageProps {
  mode: 'monitoring' | 'notifications';
}

export default function InfrastructurePage({ mode }: InfrastructurePageProps) {
  const {
    state,
    host,
    telemetrySeries,
    range,
    setRange,
    handleAckAlert,
  } = useNexus();

  return (
    <InfrastructureView
      mode={mode}
      host={host}
      telemetrySeries={telemetrySeries}
      range={range}
      onRangeChange={setRange}
      services={state.services}
      alerts={state.alerts}
      onAckAlert={handleAckAlert}
    />
  );
}
