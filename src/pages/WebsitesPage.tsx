import { WebsitesView } from '../components/views/WebsitesView';
import { useNexus } from '../context/NexusContext';

export default function WebsitesPage() {
  const {
    state,
    handleCreateWebsite,
    handleUpdateWebsite,
    handleDeleteWebsite,
  } = useNexus();

  return (
    <WebsitesView
      websites={state.websites}
      onCreateWebsite={handleCreateWebsite}
      onUpdateWebsite={handleUpdateWebsite}
      onDeleteWebsite={handleDeleteWebsite}
    />
  );
}
