import { useEffect, useState } from 'react';
import { api } from './api/client';
import Sidebar from './components/Sidebar';
import Dashboard from './components/Dashboard';
import SandboxChat from './components/SandboxChat';
import PromptScanner from './components/PromptScanner';
import RedTeamLab from './components/RedTeamLab';
import PolicyStudio from './components/PolicyStudio';
import AuditLogs from './components/AuditLogs';

export default function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [backendOnline, setBackendOnline] = useState(true);

  useEffect(() => {
    const check = () => {
      api
        .health()
        .then(() => setBackendOnline(true))
        .catch(() => setBackendOnline(false));
    };
    check();
    const timer = setInterval(check, 15000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="app-shell">
      <Sidebar activeTab={activeTab} onSelect={setActiveTab} backendOnline={backendOnline} />
      <main className="main-content">
        {activeTab === 'dashboard' && <Dashboard onNavigate={setActiveTab} />}
        {activeTab === 'sandbox' && <SandboxChat />}
        {activeTab === 'scanner' && <PromptScanner />}
        {activeTab === 'redteam' && <RedTeamLab />}
        {activeTab === 'policies' && <PolicyStudio />}
        {activeTab === 'logs' && <AuditLogs />}
      </main>
    </div>
  );
}
