import { SettingsView } from '../components/views/SettingsView';
import { useNexus } from '../context/NexusContext';

interface SettingsPageProps {
  mode: 'settings' | 'audit-logs';
}

export default function SettingsPage({ mode }: SettingsPageProps) {
  const {
    state,
    handleToggle2FA,
    handleSaveThresholds,
    handleCreateToken,
    handleRevokeToken,
  } = useNexus();

  if (!state.currentUser) return null;

  return (
    <SettingsView
      mode={mode}
      currentUser={state.currentUser}
      users={state.users}
      apiTokens={state.apiTokens}
      auditLogs={state.auditLogs}
      servers={state.servers}
      thresholds={state.alertThresholds}
      onToggle2FA={handleToggle2FA}
      onSaveThresholds={handleSaveThresholds}
      onCreateToken={handleCreateToken}
      onRevokeToken={handleRevokeToken}
    />
  );
}
