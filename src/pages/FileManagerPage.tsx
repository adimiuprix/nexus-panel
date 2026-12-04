import { FileManagerView } from '../components/views/FileManagerView';
import { useNexus } from '../context/NexusContext';

export default function FileManagerPage() {
  const { selectedServer } = useNexus();

  return <FileManagerView serverName={selectedServer.name} />;
}
