import { SecurityView } from '../components/views/SecurityView';
import { useNexus } from '../context/NexusContext';

interface SecurityPageProps {
  mode: 'firewall' | 'ssl' | 'security-audit';
}

export default function SecurityPage({ mode }: SecurityPageProps) {
  const {
    state,
    stateLoading,
    host,
    fetchState,
    handleToggleFirewall,
    handleAddFirewallRule,
    handleRemoveFirewallRule,
    handleUnbanIp,
    handleIssueSsl,
    handleRenewSsl,
    handleDeleteSsl,
  } = useNexus();

  return (
    <SecurityView
      mode={mode}
      hostname={host.hostname}
      firewallEnabled={Boolean(state.firewallEnabled)}
      firewallInstalled={Boolean(state.firewallInstalled)}
      firewallDefaultPolicy={state.firewallDefaultPolicy ?? ''}
      firewallRules={state.firewallRules}
      fail2banJails={state.fail2banJails}
      fail2banInstalled={Boolean(state.fail2banInstalled)}
      fail2banRunning={Boolean(state.fail2banRunning)}
      sslCertificates={state.sslCertificates}
      isRefreshing={stateLoading}
      onRefreshLive={fetchState}
      onToggleFirewall={handleToggleFirewall}
      onAddFirewallRule={handleAddFirewallRule}
      onRemoveFirewallRule={handleRemoveFirewallRule}
      onUnbanIp={handleUnbanIp}
      onIssueSsl={handleIssueSsl}
      onRenewSsl={handleRenewSsl}
      onDeleteSsl={handleDeleteSsl}
    />
  );
}
