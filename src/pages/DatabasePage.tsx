import { DatabaseView } from '../components/views/DatabaseView';
import { useNexus } from '../context/NexusContext';

export default function DatabasePage() {
  const {
    state,
    selectedServer,
    handleCreateDatabase,
    handleBackupDatabase,
    handleDeleteDatabase,
  } = useNexus();

  return (
    <DatabaseView
      databases={state.databases}
      databaseUsers={state.databaseUsers}
      servers={state.servers}
      selectedServerId={selectedServer.id}
      onCreateDatabase={handleCreateDatabase}
      onBackupDatabase={handleBackupDatabase}
      onDeleteDatabase={handleDeleteDatabase}
    />
  );
}
