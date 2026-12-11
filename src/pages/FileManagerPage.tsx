import { FileManagerView } from '../components/views/FileManagerView';
import { useNexus } from '../context/NexusContext';

export default function FileManagerPage() {
  const { host } = useNexus();

  return <FileManagerView hostname={host.hostname} />;
}
