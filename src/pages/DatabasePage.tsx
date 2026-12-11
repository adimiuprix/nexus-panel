import { DatabaseView } from '../components/views/DatabaseView';
import { useNexus } from '../context/NexusContext';

export default function DatabasePage() {
  const {
    state,
    handleCreateDatabase,
    handleBackupDatabase,
    handleDeleteDatabase,
  } = useNexus();

  return (
    <DatabaseView
      databases={state.databases}
      databaseUsers={state.databaseUsers}
      onCreateDatabase={handleCreateDatabase}
      onBackupDatabase={handleBackupDatabase}
      onDeleteDatabase={handleDeleteDatabase}
    />
  );
}
