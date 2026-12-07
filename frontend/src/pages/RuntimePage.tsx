import { useNavigate, useParams } from 'react-router';
import { RuntimeView } from '../components/views/RuntimeView';
import { useNexus } from '../context/NexusContext';
import { getSectionPath } from '../routes/navConfig';
import { formatPhpSlug } from '../utils/nexusRules';

export default function RuntimePage() {
  const { state, handlePhpAction, handleRuntimeProcessAction } = useNexus();
  const { slug } = useParams<{ slug?: string }>();
  const navigate = useNavigate();

  const normalizedSlug = slug
    ? slug.startsWith('php-')
      ? slug
      : formatPhpSlug(slug)
    : null;

  return (
    <RuntimeView
      phpVersions={state.phpVersions}
      runtimeProcesses={state.runtimeProcesses}
      selectedSlug={normalizedSlug}
      onSelectSlug={(nextSlug) => navigate(getSectionPath('runtime', nextSlug))}
      onPhpAction={handlePhpAction}
      onProcessAction={handleRuntimeProcessAction}
    />
  );
}
