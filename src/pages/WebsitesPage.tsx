import { WebsitesView } from '../components/views/WebsitesView';
import { useNexus } from '../context/NexusContext';

export default function WebsitesPage() {
  const {
    state,
    selectedServer,
    handleCreateWebsite,
    handleUpdateWebsite,
    handleDeleteWebsite,
  } = useNexus();

  return (
    <WebsitesView
      websites={state.websites}
      servers={state.servers}
      selectedServerId={selectedServer.id}
      onCreateWebsite={handleCreateWebsite}
      onUpdateWebsite={handleUpdateWebsite}
      onDeleteWebsite={handleDeleteWebsite}
    />
  );
}
