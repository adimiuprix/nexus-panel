import { DeploymentView } from '../components/views/DeploymentView';
import { useNexus } from '../context/NexusContext';

export default function DeploymentPage() {
  const {
    state,
    selectedServer,
    handleCreateDeployment,
    handleTriggerDeploy,
    handleRollback,
  } = useNexus();

  return (
    <DeploymentView
      serverId={selectedServer.id}
      serverName={selectedServer.name}
      deployments={state.deployments}
      onCreateDeployment={handleCreateDeployment}
      onTriggerDeploy={handleTriggerDeploy}
      onRollback={handleRollback}
    />
  );
}
