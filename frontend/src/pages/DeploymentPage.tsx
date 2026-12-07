import { DeploymentView } from '../components/views/DeploymentView';
import { useNexus } from '../context/NexusContext';

export default function DeploymentPage() {
  const {
    state,
    handleCreateDeployment,
    handleTriggerDeploy,
    handleRollback,
  } = useNexus();

  return (
    <DeploymentView
      deployments={state.deployments}
      onCreateDeployment={handleCreateDeployment}
      onTriggerDeploy={handleTriggerDeploy}
      onRollback={handleRollback}
    />
  );
}
