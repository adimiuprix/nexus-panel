import { BackupView } from '../components/views/BackupView';
import { useNexus } from '../context/NexusContext';

export default function BackupPage() {
  const {
    state,
    selectedServer,
    handleCreateBackup,
    handleRestoreBackup,
    handleDeleteBackup,
  } = useNexus();

  return (
    <BackupView
      serverId={selectedServer.id}
      servers={state.servers}
      backups={state.backups}
      onCreateBackup={handleCreateBackup}
      onRestoreBackup={handleRestoreBackup}
      onDeleteBackup={handleDeleteBackup}
    />
  );
}
