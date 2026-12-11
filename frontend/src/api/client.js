const API_BASE = '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  getMetrics: () => request('/metrics'),
  inspect: (payload) =>
    request('/guard/inspect', { method: 'POST', body: JSON.stringify(payload) }),
  chat: (payload) =>
    request('/guard/chat', { method: 'POST', body: JSON.stringify(payload) }),
  getRedTeamCases: () => request('/guard/redteam/cases'),
  runRedTeam: () => request('/guard/redteam/run', { method: 'POST' }),
  getPolicies: () => request('/policies'),
  createPolicy: (payload) =>
    request('/policies', { method: 'POST', body: JSON.stringify(payload) }),
  updatePolicy: (id, payload) =>
    request(`/policies/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deletePolicy: (id) => request(`/policies/${id}`, { method: 'DELETE' }),
  getLogs: ({ limit = 50, verdict = 'ALL', search = '' } = {}) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (verdict && verdict !== 'ALL') params.set('verdict', verdict);
    if (search.trim()) params.set('search', search.trim());
    return request(`/logs?${params.toString()}`);
  },
  clearLogs: () => request('/logs', { method: 'DELETE' }),
  getSettings: () => request('/settings'),
  updateSettings: (payload) =>
    request('/settings', { method: 'PATCH', body: JSON.stringify(payload) }),
};
