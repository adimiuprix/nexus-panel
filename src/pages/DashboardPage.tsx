import { useNavigate } from 'react-router';
import { DashboardView } from '../components/views/DashboardView';
import { useNexus } from '../context/NexusContext';
import { getSectionPath } from '../routes/navConfig';

export default function DashboardPage() {
  const {
    state,
    selectedServer,
    telemetrySeries,
    range,
    setRange,
    handleServiceAction,
  } = useNexus();
  const navigate = useNavigate();

  return (
    <DashboardView
      server={selectedServer}
      websites={state.websites}
      databases={state.databases}
      telemetrySeries={telemetrySeries}
      range={range}
      onRangeChange={setRange}
      services={state.services}
      deployments={state.deployments}
      alerts={state.alerts}
      backups={state.backups}
      auditLogs={state.auditLogs}
      onNavigate={(id) => navigate(getSectionPath(id))}
      onServiceAction={handleServiceAction}
    />
  );
}
