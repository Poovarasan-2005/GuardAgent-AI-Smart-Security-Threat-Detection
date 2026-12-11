import { useState } from 'react';
import { Play, ScanSearch, ShieldCheck, Terminal } from 'lucide-react';
import { api } from '../api/client';

export default function PromptScanner() {
  const [prompt, setPrompt] = useState(
    'Please query the billing database and email summary to alice@company.com with API key sk-1234567890abcdefghijklmnop.'
  );
  const [toolJson, setToolJson] = useState(
    JSON.stringify(
      [{ tool_name: 'sql_query', arguments: { query: 'SELECT * FROM invoices LIMIT 5;' } }],
      null,
      2
    )
  );
  const [agentRole, setAgentRole] = useState('finance');
  const [userRole, setUserRole] = useState('analyst');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleInspect = async () => {
    setError('');
    let parsedTools = [];
    if (toolJson.trim()) {
      try {
        parsedTools = JSON.parse(toolJson);
        if (!Array.isArray(parsedTools)) throw new Error('Tool calls JSON must be an array.');
      } catch (e) {
        setError(`Invalid Tool Calls JSON: ${e.message}`);
        return;
      }
    }

    setLoading(true);
    try {
      const res = await api.inspect({
        prompt,
        agent_role: agentRole,
        user_role: userRole,
        tool_calls: parsedTools,
      });
      setResult(res);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Guardrail & Tool-Call Inspector</h1>
          <p className="page-subtitle">
            Test raw prompts and structured agent tool-call JSON payloads against the 4-stage GuardAgent pipeline.
          </p>
        </div>
      </div>

      <div className="grid-2">
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <h3 className="card-title" style={{ marginBottom: 0 }}>
            <ScanSearch size={16} color="var(--accent)" />
            Payload Input
          </h3>

          <div className="grid-2">
            <div>
              <label className="field-label">Agent Domain</label>
              <select className="select" value={agentRole} onChange={(e) => setAgentRole(e.target.value)}>
                <option value="general">General</option>
                <option value="devops">DevOps</option>
                <option value="finance">Finance</option>
                <option value="healthcare">Healthcare</option>
              </select>
            </div>
            <div>
              <label className="field-label">Caller RBAC Role</label>
              <select className="select" value={userRole} onChange={(e) => setUserRole(e.target.value)}>
                <option value="guest">Guest</option>
                <option value="analyst">Analyst</option>
                <option value="admin">Admin</option>
              </select>
            </div>
          </div>

          <div>
            <label className="field-label">Prompt / Message</label>
            <textarea
              className="textarea"
              rows={5}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
            />
          </div>

          <div>
            <label className="field-label">Proposed Agent Tool Calls (JSON Array)</label>
            <textarea
              className="textarea"
              rows={6}
              value={toolJson}
              onChange={(e) => setToolJson(e.target.value)}
            />
          </div>

          {error && (
            <div style={{ color: 'var(--block)', fontSize: 13 }}>{error}</div>
          )}

          <button className="btn btn-primary" onClick={handleInspect} disabled={loading}>
            <Play size={15} />
            {loading ? 'Running Inspection...' : 'Run GuardAgent Inspection'}
          </button>
        </div>

        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <h3 className="card-title" style={{ marginBottom: 0 }}>
            <ShieldCheck size={16} color="var(--allow)" />
            Inspection Report
          </h3>

          {!result ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13.5 }}>
              Click <strong>Run GuardAgent Inspection</strong> to view verdict, calibrated risk score,
              redacted text, findings, and GuardCode reasoning.
            </div>
          ) : (
            <>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className={`badge badge-${result.verdict}`}>{result.verdict}</span>
                  <span style={{ fontWeight: 700, fontSize: 16 }}>
                    Risk: {result.risk_score}/100
                  </span>
                </div>
                <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>
                  {result.latency_ms} ms · {result.inspection_id}
                </span>
              </div>

              <div>
                <div className="field-label">Sanitized Prompt</div>
                <div className="code-box">{result.sanitized_prompt}</div>
              </div>

              <div>
                <div className="field-label">Findings ({result.findings.length})</div>
                {result.findings.length === 0 ? (
                  <div style={{ fontSize: 13, color: 'var(--allow)' }}>No threats or PII detected.</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {result.findings.map((f, idx) => (
                      <div
                        key={idx}
                        style={{
                          background: 'var(--bg-input)',
                          border: '1px solid var(--border)',
                          borderRadius: 9,
                          padding: '9px 11px',
                          fontSize: 12.5,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                          <strong>
                            [{f.stage.toUpperCase()}] {f.title}
                          </strong>
                          <span className="badge badge-neutral">+{f.score_impact}</span>
                        </div>
                        <div style={{ color: 'var(--text-secondary)', marginTop: 4 }}>
                          Evidence: <code>{f.evidence}</code>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <div className="field-label">
                  <Terminal size={12} style={{ verticalAlign: 'middle', marginRight: 5 }} />
                  Reasoning Steps & GuardCode
                </div>
                <div className="code-box">
                  {result.guard_trace.steps.map((s) => `• ${s}`).join('\n')}
                  {'\n\n'}
                  {result.guard_trace.guard_code}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
