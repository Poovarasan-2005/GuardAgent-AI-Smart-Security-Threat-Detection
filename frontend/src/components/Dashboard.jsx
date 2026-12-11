import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../api/client';

export default function Dashboard({ onNavigate }) {
  const [metrics, setMetrics] = useState(null);
  const [recentLogs, setRecentLogs] = useState([]);
  const [loading, setLoading] = useState(true);

  const loadData = async () => {
    setLoading(true);
    try {
      const [m, logs] = await Promise.all([api.getMetrics(), api.getLogs({ limit: 6 })]);
      setMetrics(m);
      setRecentLogs(logs);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const total = metrics?.total_inspections || 0;
  const verdicts = metrics?.verdict_breakdown || { ALLOW: 0, REDACT: 0, WARN: 0, BLOCK: 0 };
  const stages = metrics?.threat_stages || { injection: 0, pii: 0, policy: 0, llm_verifier: 0 };
  const blockedRate = total ? Math.round((verdicts.BLOCK / total) * 100) : 0;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Operations Overview</h1>
          <p className="page-subtitle">
            Real-time telemetry across prompt injection, PII redaction, and knowledge-enabled tool guardrails.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn" onClick={loadData} disabled={loading}>
            <RefreshCw size={15} />
            Refresh
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('redteam')}>
            <FlaskConical size={15} />
            Run Red-Team Suite
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Total Inspections</span>
            <Activity size={16} color="var(--accent)" />
          </div>
          <div className="kpi-value">{total}</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {metrics?.active_policies ?? 0} active guardrail policies
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Threats Blocked</span>
            <ShieldAlert size={16} color="var(--block)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--block)' }}>
            {verdicts.BLOCK}
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {blockedRate}% block rate · {verdicts.REDACT} redacted
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Avg Inspection Latency</span>
            <Clock size={16} color="var(--allow)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--allow)' }}>
            {metrics?.avg_latency_ms ?? 0} ms
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Low-overhead pre/post execution check
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Avg Risk Score</span>
            <AlertTriangle size={16} color="var(--warn)" />
          </div>
          <div className="kpi-value" style={{ color: 'var(--warn)' }}>
            {metrics?.avg_risk_score ?? 0} / 100
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Calibrated across 4 inspection stages
          </div>
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: 18 }}>
        <div className="card">
          <h3 className="card-title">
            <ShieldCheck size={16} color="var(--accent)" />
            Verdict Distribution
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            {[
              { key: 'ALLOW', label: 'Allowed Clean', color: 'var(--allow)' },
              { key: 'REDACT', label: 'PII Redacted', color: 'var(--redact)' },
              { key: 'WARN', label: 'Flagged Warning', color: 'var(--warn)' },
              { key: 'BLOCK', label: 'Blocked Threat', color: 'var(--block)' },
            ].map((item) => {
              const count = verdicts[item.key] || 0;
              const pct = total ? Math.round((count / total) * 100) : 0;
              return (
                <div key={item.key}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: 12.5,
                      marginBottom: 5,
                    }}
                  >
                    <span>{item.label}</span>
                    <span style={{ color: 'var(--text-secondary)' }}>
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill"
                      style={{ width: `${pct}%`, background: item.color }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card">
          <h3 className="card-title">
            <ShieldAlert size={16} color="var(--block)" />
            Detections by Pipeline Stage
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            {[
              { key: 'injection', label: 'Stage 1: Prompt Injection & Jailbreak', color: '#f43f5e' },
              { key: 'pii', label: 'Stage 2: PII & Secret Leakage', color: '#a855f7' },
              { key: 'policy', label: 'Stage 3: Tool & RBAC Policy Guard', color: '#f59e0b' },
              { key: 'llm_verifier', label: 'Stage 4: Optional Semantic Verifier', color: '#38bdf8' },
            ].map((st) => {
              const val = stages[st.key] || 0;
              const maxStage = Math.max(1, ...Object.values(stages));
              const pct = Math.round((val / maxStage) * 100);
              return (
                <div key={st.key}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: 12.5,
                      marginBottom: 5,
                    }}
                  >
                    <span>{st.label}</span>
                    <span style={{ color: 'var(--text-secondary)' }}>{val} triggers</span>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill"
                      style={{ width: `${val ? pct : 0}%`, background: st.color }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="card">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 12,
          }}
        >
          <h3 className="card-title" style={{ margin: 0 }}>
            <CheckCircle2 size={16} color="var(--accent)" />
            Recent Guardrail Inspections
          </h3>
          <button className="btn btn-sm" onClick={() => onNavigate('logs')}>
            View All Logs
          </button>
        </div>

        {recentLogs.length === 0 ? (
          <div style={{ padding: '24px 0', color: 'var(--text-muted)', fontSize: 13.5 }}>
            No inspections logged yet. Try the <strong>Protected Agent Chat</strong> or run the{' '}
            <strong>Red-Team Lab</strong> to generate live security telemetry.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Verdict</th>
                  <th>Risk</th>
                  <th>Role / Agent</th>
                  <th>Prompt Preview</th>
                  <th>Findings</th>
                  <th>Latency</th>
                </tr>
              </thead>
              <tbody>
                {recentLogs.map((log) => (
                  <tr key={log.inspection_id}>
                    <td>
                      <span className={`badge badge-${log.verdict}`}>{log.verdict}</span>
                    </td>
                    <td style={{ fontWeight: 600 }}>{log.risk_score}/100</td>
                    <td>
                      <span className="badge badge-neutral">
                        {log.user_role} → {log.agent_role}
                      </span>
                    </td>
                    <td style={{ maxWidth: 380, color: 'var(--text-secondary)' }}>
                      {log.prompt_preview}
                    </td>
                    <td>{log.findings?.length || 0}</td>
                    <td style={{ color: 'var(--text-muted)' }}>{log.latency_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
