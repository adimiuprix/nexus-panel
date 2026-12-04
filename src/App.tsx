import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { NexusProvider } from './context/NexusContext';
import { PanelLayout } from './layouts/PanelLayout';
import BackupPage from './pages/BackupPage';
import DashboardPage from './pages/DashboardPage';
import DatabasePage from './pages/DatabasePage';
import DeploymentPage from './pages/DeploymentPage';
import FileManagerPage from './pages/FileManagerPage';
import InfrastructurePage from './pages/InfrastructurePage';
import LoginPage from './pages/LoginPage';
import RuntimePage from './pages/RuntimePage';
import SecurityPage from './pages/SecurityPage';
import SettingsPage from './pages/SettingsPage';
import SystemPage from './pages/SystemPage';
import WebsitesPage from './pages/WebsitesPage';

export default function App() {
  return (
    <NexusProvider>
      <BrowserRouter useTransitions={false}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />

          <Route path="/" element={<PanelLayout />}>
            <Route index element={<DashboardPage />} />
            <Route path="dashboard" element={<DashboardPage />} />

            <Route path="notifications" element={<InfrastructurePage mode="notifications" />} />
            <Route path="servers" element={<InfrastructurePage mode="servers" />} />
            <Route path="server-groups" element={<InfrastructurePage mode="server-groups" />} />
            <Route path="monitoring" element={<InfrastructurePage mode="monitoring" />} />

            <Route path="websites" element={<WebsitesPage />} />
            <Route path="runtime" element={<RuntimePage />} />
            <Route path="runtime/:slug" element={<RuntimePage />} />
            <Route path="databases" element={<DatabasePage />} />
            <Route path="files" element={<FileManagerPage />} />

            <Route path="firewall" element={<SecurityPage mode="firewall" />} />
            <Route path="ssl" element={<SecurityPage mode="ssl" />} />
            <Route path="security-audit" element={<SecurityPage mode="security-audit" />} />

            <Route path="deployments" element={<DeploymentPage />} />
            <Route path="services" element={<SystemPage mode="services" />} />
            <Route path="cron" element={<SystemPage mode="cron" />} />
            <Route path="terminal" element={<SystemPage mode="terminal" />} />
            <Route path="backups" element={<BackupPage />} />

            <Route path="settings" element={<SettingsPage mode="settings" />} />
            <Route path="audit-logs" element={<SettingsPage mode="audit-logs" />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </NexusProvider>
  );
}
