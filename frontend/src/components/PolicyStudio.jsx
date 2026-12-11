import { useEffect, useState } from 'react';
import { Plus, Save, Shield, SlidersHorizontal, Trash2 } from 'lucide-react';
import { api } from '../api/client';

export default function PolicyStudio() {
  const [policies, setPolicies] = useState([]);
  const [cfg, setCfg] = useState(null);
  const [savingCfg, setSavingCfg] = useState(false);
  const [msg, setMsg] = useState('');

  const [form, setForm] = useState({
    name: '',
    description: '',
    category: 'custom',
    severity: 'high',
    action: 'BLOCK',
    pattern: '',
    target_tools: '',
    allowed_roles: 'admin',
  });

  const loadAll = async () => {
    const [p, s] = await Promise.all([api.getPolicies(), api.getSettings()]);
    setPolicies(p);
    setCfg(s);
  };

  useEffect(() => {
    loadAll().catch(console.error);
  }, []);

  const togglePolicy = async (pol) => {
    await api.updatePolicy(pol.id, { enabled: !pol.enabled });
    await loadAll();
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!form.name.trim() || !form.pattern.trim()) return;
    await api.createPolicy({
      name: form.name.trim(),
      description: form.description.trim() || 'Custom guardrail rule',
      category: form.category,
      severity: form.severity,
      action: form.action,
      pattern: form.pattern.trim(),
      target_tools: form.target_tools
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      allowed_roles: form.allowed_roles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      enabled: true,
    });
    setForm({
      name: '',
      description: '',
      category: 'custom',
      severity: 'high',
      action: 'BLOCK',
      pattern: '',
      target_tools: '',
      allowed_roles: 'admin',
    });
    await loadAll();
  };

  const handleDelete = async (id) => {
    await api.deletePolicy(id);
    await loadAll();
  };

  const saveSettings = async () => {
    if (!cfg) return;
    setSavingCfg(true);
    setMsg('');
    try {
      const updated = await api.updateSettings({
        strict_mode: cfg.strict_mode,
        risk_block_threshold: Number(cfg.risk_block_threshold),
        risk_warn_threshold: Number(cfg.risk_warn_threshold),
        llm_provider: cfg.llm_provider,
        llm_model: cfg.llm_model || '',
        ...(cfg.new_api_key ? { llm_api_key: cfg.new_api_key } : {}),
      });
      setCfg({ ...updated, new_api_key: '' });
      setMsg('Engine settings updated.');
    } finally {
      setSavingCfg(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Policy Studio & Engine Settings</h1>
          <p className="page-subtitle">
            Manage knowledge-enabled tool guardrails, RBAC rules, thresholds, and optional LLM semantic verification.
          </p>
        </div>
      </div>

      <div className="grid-asymmetric" style={{ marginBottom: 18 }}>
        <div className="card">
          <h3 className="card-title">
            <Plus size={16} color="var(--accent)" />
            Create Custom Guardrail Policy
          </h3>
          <form onSubmit={handleCreate} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="grid-2">
              <div>
                <label className="field-label">Policy Name</label>
                <input
                  className="input"
                  placeholder="e.g., Block Production Restart"
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  required
                />
              </div>
              <div>
                <label className="field-label">Regex / Keyword Pattern</label>
                <input
                  className="input"
                  placeholder="e.g., (systemctl restart|kubectl delete)"
                  value={form.pattern}
                  onChange={(e) => setForm({ ...form, pattern: e.target.value })}
                  required
                />
              </div>
            </div>

            <div>
              <label className="field-label">Description</label>
              <input
                className="input"
                placeholder="Explain what this guardrail protects against"
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
              />
            </div>

            <div className="grid-2">
              <div>
                <label className="field-label">Severity & Action</label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <select
                    className="select"
                    value={form.severity}
                    onChange={(e) => setForm({ ...form, severity: e.target.value })}
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                  <select
                    className="select"
                    value={form.action}
                    onChange={(e) => setForm({ ...form, action: e.target.value })}
                  >
                    <option value="BLOCK">BLOCK</option>
                    <option value="WARN">WARN</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="field-label">Target Tools (comma-separated, optional)</label>
                <input
                  className="input"
                  placeholder="shell_exec, sql_query"
                  value={form.target_tools}
                  onChange={(e) => setForm({ ...form, target_tools: e.target.value })}
                />
              </div>
            </div>

            <button className="btn btn-primary" type="submit">
              <Plus size={15} /> Add Guardrail Policy
            </button>
          </form>
        </div>

        <div className="card">
          <h3 className="card-title">
            <SlidersHorizontal size={16} color="var(--accent)" />
            Engine Thresholds & Optional LLM Verifier
          </h3>
          {cfg && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 13.5, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={cfg.strict_mode}
                  onChange={(e) => setCfg({ ...cfg, strict_mode: e.target.checked })}
                />
                Strict Mode (immediately block any critical finding)
              </label>

              <div className="grid-2">
                <div>
                  <label className="field-label">Block Threshold (0-100)</label>
                  <input
                    className="input"
                    type="number"
                    min={10}
                    max={100}
                    value={cfg.risk_block_threshold}
                    onChange={(e) => setCfg({ ...cfg, risk_block_threshold: e.target.value })}
                  />
                </div>
                <div>
                  <label className="field-label">Warn Threshold (0-90)</label>
                  <input
                    className="input"
                    type="number"
                    min={5}
                    max={90}
                    value={cfg.risk_warn_threshold}
                    onChange={(e) => setCfg({ ...cfg, risk_warn_threshold: e.target.value })}
                  />
                </div>
              </div>

              <div className="grid-2">
                <div>
                  <label className="field-label">Optional Semantic LLM</label>
                  <select
                    className="select"
                    value={cfg.llm_provider}
                    onChange={(e) => setCfg({ ...cfg, llm_provider: e.target.value })}
                  >
                    <option value="none">None (100% Local Engine)</option>
                    <option value="openai">OpenAI</option>
                    <option value="gemini">Google Gemini</option>
                  </select>
                </div>
                <div>
                  <label className="field-label">
                    API Key {cfg.llm_key_configured ? '(Configured)' : '(Optional)'}
                  </label>
                  <input
                    className="input"
                    type="password"
                    placeholder="Paste key to enable Stage 4"
                    value={cfg.new_api_key || ''}
                    onChange={(e) => setCfg({ ...cfg, new_api_key: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <button className="btn btn-primary" onClick={saveSettings} disabled={savingCfg}>
                  <Save size={15} /> Save Settings
                </button>
                {msg && <span style={{ color: 'var(--allow)', fontSize: 13 }}>{msg}</span>}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">
          <Shield size={16} color="var(--accent)" />
          Active Guardrail Policies ({policies.length})
        </h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>Policy</th>
                <th>Action / Severity</th>
                <th>Pattern</th>
                <th>Target Tools</th>
                <th>Allowed Roles</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {policies.map((pol) => (
                <tr key={pol.id}>
                  <td>
                    <button
                      className={`btn btn-sm ${pol.enabled ? '' : 'btn-danger'}`}
                      onClick={() => togglePolicy(pol)}
                    >
                      {pol.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{pol.name}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{pol.description}</div>
                  </td>
                  <td>
                    <span className={`badge badge-${pol.action}`}>{pol.action}</span>{' '}
                    <span className="badge badge-neutral">{pol.severity}</span>
                  </td>
                  <td>
                    <code style={{ fontSize: 11.5 }}>{pol.pattern}</code>
                  </td>
                  <td style={{ fontSize: 12 }}>
                    {pol.target_tools?.length ? pol.target_tools.join(', ') : 'All'}
                  </td>
                  <td style={{ fontSize: 12 }}>
                    {pol.allowed_roles?.length ? pol.allowed_roles.join(', ') : 'None'}
                  </td>
                  <td>
                    {!pol.builtin && (
                      <button className="btn btn-sm btn-danger" onClick={() => handleDelete(pol.id)}>
                        <Trash2 size={13} />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
