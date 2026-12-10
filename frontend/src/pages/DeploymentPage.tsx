import { DeploymentView } from '../components/views/DeploymentView';
import { useNexus } from '../context/NexusContext';

export default function DeploymentPage() {
  const {
    state,
    fetchState,
    handleCreateDeployment,
    handleTriggerDeploy,
    handleRollback,
    handleUpdateDeploymentEnv,
    handleUpdateDeploymentConfig,
    handleDeleteDeployment,
    patchDeploymentInState,
  } = useNexus();

  return (
    <DeploymentView
      deployments={state.deployments}
      websites={state.websites}
      onCreateDeployment={handleCreateDeployment}
      onTriggerDeploy={handleTriggerDeploy}
      onRollback={handleRollback}
      onUpdateEnv={handleUpdateDeploymentEnv}
      onUpdateConfig={handleUpdateDeploymentConfig}
      onDeleteDeployment={handleDeleteDeployment}
      onPatchDeployment={patchDeploymentInState}
      onRefreshState={fetchState}
    />
  );
}
