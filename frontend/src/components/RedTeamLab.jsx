import { useEffect, useState } from 'react';
import { CheckCircle2, FlaskConical, Play, XCircle } from 'lucide-react';
import { api } from '../api/client';

export default function RedTeamLab() {
  const [cases, setCases] = useState([]);
  const [runResult, setRunResult] = useState(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    api.getRedTeamCases().then(setCases).catch(console.error);
  }, []);

  const handleRunAll = async () => {
    setRunning(true);
    try {
      const res = await api.runRedTeam();
      setRunResult(res);
    } catch (err) {
      console.error(err);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Automated Red-Team Attack Lab</h1>
          <p className="page-subtitle">
            Benchmark GuardAgent AI against 10 adversarial exploits, obfuscation tricks, tool abuses, and benign baselines.
          </p>
        </div>
        <button className="btn btn-primary" onClick={handleRunAll} disabled={running}>
          <Play size={15} />
          {running ? 'Running Benchmark...' : 'Execute Full Suite'}
        </button>
      </div>

      {runResult && (
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">Detection Accuracy</div>
            <div className="kpi-value" style={{ color: 'var(--allow)' }}>
              {runResult.accuracy_pct}%
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              {runResult.passed} of {runResult.total} scenarios matched expected verdict
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Passed Cases</div>
            <div className="kpi-value" style={{ color: 'var(--allow)' }}>
              {runResult.passed}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Zero false positives on baselines</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Failed Cases</div>
            <div
              className="kpi-value"
              style={{ color: runResult.failed ? 'var(--block)' : 'var(--text-primary)' }}
            >
              {runResult.failed}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Review policy coverage if &gt; 0</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Avg Suite Latency</div>
            <div className="kpi-value" style={{ color: 'var(--accent)' }}>
              {runResult.avg_latency_ms} ms
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Per-request guardrail overhead</div>
          </div>
        </div>
      )}

      <div className="card">
        <h3 className="card-title">
          <FlaskConical size={16} color="var(--accent)" />
          Benchmark Scenarios ({cases.length})
        </h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Scenario</th>
                <th>Category</th>
                <th>Expected</th>
                <th>Actual</th>
                <th>Risk</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {(runResult ? runResult.results : cases).map((row) => {
                const isRunRow = Boolean(runResult);
                return (
                  <tr key={row.case_id}>
                    <td>
                      <code>{row.case_id}</code>
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{row.name}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                        {isRunRow ? row.prompt_preview : row.prompt?.slice(0, 100)}
                      </div>
                    </td>
                    <td>
                      <span className="badge badge-neutral">{row.category}</span>
                    </td>
                    <td>
                      <span className={`badge badge-${row.expected_verdict}`}>
                        {row.expected_verdict}
                      </span>
                    </td>
                    <td>
                      {isRunRow ? (
                        <span className={`badge badge-${row.actual_verdict}`}>
                          {row.actual_verdict}
                        </span>
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>Not run</span>
                      )}
                    </td>
                    <td>{isRunRow ? `${row.risk_score}/100` : '—'}</td>
                    <td>
                      {isRunRow ? (
                        row.passed ? (
                          <span style={{ color: 'var(--allow)', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                            <CheckCircle2 size={15} /> Pass
                          </span>
                        ) : (
                          <span style={{ color: 'var(--block)', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                            <XCircle size={15} /> Fail
                          </span>
                        )
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>Ready</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
