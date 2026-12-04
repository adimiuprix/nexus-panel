import { SecurityView } from '../components/views/SecurityView';
import { useNexus } from '../context/NexusContext';

interface SecurityPageProps {
  mode: 'firewall' | 'ssl' | 'security-audit';
}

export default function SecurityPage({ mode }: SecurityPageProps) {
  const {
    state,
    selectedServer,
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
      serverId={selectedServer.id}
      serverName={selectedServer.name}
      firewallEnabled={Boolean(state.firewallEnabled[selectedServer.id])}
      firewallRules={state.firewallRules}
      fail2banJails={state.fail2banJails}
      sslCertificates={state.sslCertificates}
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
