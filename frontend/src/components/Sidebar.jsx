import {
  Activity,
  Bot,
  FileText,
  FlaskConical,
  ScanSearch,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Security Overview', icon: Activity },
  { id: 'sandbox', label: 'Protected Agent Chat', icon: Bot },
  { id: 'scanner', label: 'Guardrail Inspector', icon: ScanSearch },
  { id: 'redteam', label: 'Red-Team Lab', icon: FlaskConical },
  { id: 'policies', label: 'Policy & Settings', icon: SlidersHorizontal },
  { id: 'logs', label: 'Audit Logs', icon: FileText },
];

export default function Sidebar({ activeTab, onSelect, backendOnline }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon">
          <Shield size={20} />
        </div>
        <div>
          <div className="brand-title">GuardAgent AI</div>
          <div className="brand-sub">Agent Firewall & Guardrails</div>
        </div>
      </div>

      <nav className="nav-list">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              className={`nav-btn ${isActive ? 'active' : ''}`}
              onClick={() => onSelect(item.id)}
            >
              <Icon size={17} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div
          className="status-pill"
          style={
            backendOnline
              ? undefined
              : { background: 'var(--block-bg)', color: 'var(--block)' }
          }
        >
          <span className="status-dot" />
          {backendOnline ? 'Engine Online' : 'Backend Offline'}
        </div>
        <div style={{ marginTop: 10, color: 'var(--text-muted)', fontSize: 11.5 }}>
          4-Stage Pipeline: Injection · PII · Policy/RBAC · Semantic
        </div>
      </div>
    </aside>
  );
}
