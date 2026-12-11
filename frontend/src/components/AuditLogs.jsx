import { useEffect, useState } from 'react';
import { Download, FileText, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../api/client';

export default function AuditLogs() {
  const [logs, setLogs] = useState([]);
  const [verdict, setVerdict] = useState('ALL');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);

  const loadLogs = async () => {
    const data = await api.getLogs({ limit: 80, verdict, search });
    setLogs(data);
    if (selected) {
      const match = data.find((d) => d.inspection_id === selected.inspection_id);
      if (match) setSelected(match);
    }
  };

  useEffect(() => {
    loadLogs().catch(console.error);
  }, [verdict]);

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `guardagent-audit-logs-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleClear = async () => {
    await api.clearLogs();
    setSelected(null);
    await loadLogs();
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Inspection & GuardCode Audit Logs</h1>
          <p className="page-subtitle">
            Persistent SQLite audit trail of every prompt inspection, PII redaction, and tool-guard verification.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn" onClick={handleExport} disabled={logs.length === 0}>
            <Download size={15} /> Export JSON
          </button>
          <button className="btn btn-danger" onClick={handleClear} disabled={logs.length === 0}>
            <Trash2 size={15} /> Clear Logs
          </button>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 220, display: 'flex', gap: 8 }}>
            <input
              className="input"
              placeholder="Search prompt or finding..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadLogs()}
            />
            <button className="btn" onClick={loadLogs}>
              <Search size={15} />
            </button>
          </div>
          <select
            className="select"
            style={{ width: 170 }}
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
          >
            <option value="ALL">All Verdicts</option>
            <option value="ALLOW">ALLOW</option>
            <option value="REDACT">REDACT</option>
            <option value="WARN">WARN</option>
            <option value="BLOCK">BLOCK</option>
          </select>
          <button className="btn" onClick={loadLogs}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      <div className={selected ? 'grid-asymmetric' : ''}>
        <div className="card">
          <h3 className="card-title">
            <FileText size={16} color="var(--accent)" />
            Events ({logs.length})
          </h3>
          {logs.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13.5 }}>
              No audit events match your filter.
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Verdict</th>
                    <th>Risk</th>
                    <th>Context</th>
                    <th>Prompt Preview</th>
                    <th>Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <tr
                      key={log.inspection_id}
                      onClick={() => setSelected(log)}
                      style={{
                        cursor: 'pointer',
                        background:
                          selected?.inspection_id === log.inspection_id
                            ? 'rgba(56, 189, 248, 0.08)'
                            : undefined,
                      }}
                    >
                      <td>
                        <span className={`badge badge-${log.verdict}`}>{log.verdict}</span>
                      </td>
                      <td style={{ fontWeight: 600 }}>{log.risk_score}</td>
                      <td>
                        <span className="badge badge-neutral">
                          {log.user_role} / {log.agent_role}
                        </span>
                      </td>
                      <td style={{ maxWidth: 320, color: 'var(--text-secondary)' }}>
                        {log.prompt_preview}
                      </td>
                      <td>{log.findings?.length || 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {selected && (
          <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                Event Detail · {selected.inspection_id}
              </h3>
              <button className="btn btn-sm" onClick={() => setSelected(null)}>
                Close
              </button>
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Created: {new Date(selected.created_at).toLocaleString()} · {selected.latency_ms} ms
            </div>
            <div>
              <div className="field-label">Sanitized Prompt</div>
              <div className="code-box">{selected.sanitized_prompt}</div>
            </div>
            <div>
              <div className="field-label">GuardCode Reasoning</div>
              <div className="code-box">
                {selected.guard_trace?.steps?.join('\n')}
                {'\n\n'}
                {selected.guard_trace?.guard_code}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
