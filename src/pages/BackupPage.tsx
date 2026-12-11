import { BackupView } from '../components/views/BackupView';
import { useNexus } from '../context/NexusContext';

export default function BackupPage() {
  const {
    state,
    handleCreateBackup,
    handleRestoreBackup,
    handleDeleteBackup,
  } = useNexus();

  return (
    <BackupView
      backups={state.backups}
      onCreateBackup={handleCreateBackup}
      onRestoreBackup={handleRestoreBackup}
      onDeleteBackup={handleDeleteBackup}
    />
  );
}
