import { useEffect, useMemo, useState } from 'react';
import { ArcElement, Chart as ChartJS, CategoryScale, LinearScale, LineElement, BarElement, PointElement, Tooltip, Legend, Title } from 'chart.js';
import { Bar, Line } from 'react-chartjs-2';
import { normalizeApiUrl, postLogin, apiRequest } from './api';

ChartJS.register(ArcElement, CategoryScale, LinearScale, LineElement, BarElement, PointElement, Tooltip, Legend, Title);

const defaultApiUrl = 'http://localhost:8000/api/v1';
const savedApiUrl = sessionStorage.getItem('soc_api_url') || localStorage.getItem('soc_api_url') || defaultApiUrl;

const severityColors = {
  low: '#4caf78',
  medium: '#e0b341',
  high: '#e0793f',
  critical: '#e0473f',
};

function Badge({ value, variant }) {
  return (
    <span className={`badge ${variant || value}`}>{value?.replace('_', ' ')}</span>
  );
}

function formatTime(value) {
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

function App() {
  const [apiUrl, setApiUrl] = useState(savedApiUrl);
  const [token, setToken] = useState(sessionStorage.getItem('soc_token') || '');
  const [user, setUser] = useState({ username: sessionStorage.getItem('soc_user') || '', role: sessionStorage.getItem('soc_role') || '' });
  const [loginError, setLoginError] = useState('');
  const [authLoading, setAuthLoading] = useState(!token);
  const [activeTab, setActiveTab] = useState('overview');
  const [overview, setOverview] = useState(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [hours, setHours] = useState('24');
  const [events, setEvents] = useState({ items: [], page: 1, pages: 1, total: 0 });
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventFilters, setEventFilters] = useState({ severity: '', source_ip: '', label: '' });
  const [incidents, setIncidents] = useState({ items: [], page: 1, pages: 1, total: 0 });
  const [incidentsLoading, setIncidentsLoading] = useState(false);
  const [incidentFilters, setIncidentFilters] = useState({ status: '', severity: '' });
  const [modal, setModal] = useState({ open: false, incidentId: null, status: 'open', assignee: '', notes: '' });
  const [vtInput, setVtInput] = useState('');
  const [vtType, setVtType] = useState('ip');
  const [vtResult, setVtResult] = useState(null);
  const [vtMessage, setVtMessage] = useState('');

  const apiBase = useMemo(() => normalizeApiUrl(apiUrl) || defaultApiUrl, [apiUrl]);
  const isLoggedIn = Boolean(token);

  useEffect(() => {
    if (token) {
      setAuthLoading(false);
      loadOverview();
      if (activeTab === 'events') loadEvents(1);
      if (activeTab === 'incidents') loadIncidents(1);
      return;
    }

    let cancelled = false;
    async function autoLogin() {
      setAuthLoading(true);
      setLoginError('');
      try {
        const data = await postLogin(apiBase, 'admin', 'siem_admin_password');
        if (cancelled) return;
        setToken(data.access_token);
        setUser({ username: data.username, role: data.role });
        sessionStorage.setItem('soc_token', data.access_token);
        sessionStorage.setItem('soc_user', data.username);
        sessionStorage.setItem('soc_role', data.role);
        setAuthLoading(false);
      } catch (err) {
        if (!cancelled) {
          setAuthLoading(false);
          setLoginError(err.message || 'Could not reach API — check API URL.');
        }
      }
    }

    autoLogin();
    return () => {
      cancelled = true;
    };
  }, [apiBase, token, activeTab]);

  useEffect(() => {
    if (activeTab === 'events' && isLoggedIn) loadEvents(events.page);
    if (activeTab === 'incidents' && isLoggedIn) loadIncidents(incidents.page);
  }, [activeTab]);

  function saveApiUrl() {
    const normalized = normalizeApiUrl(apiUrl) || defaultApiUrl;
    localStorage.setItem('soc_api_url', normalized);
    sessionStorage.setItem('soc_api_url', normalized);
    setApiUrl(normalized);
    setVtMessage('Saved ✓');
    window.setTimeout(() => setVtMessage(''), 1500);
  }

  async function handleLogin(event) {
    event.preventDefault();
    setLoginError('');

    try {
      const data = await postLogin(apiBase, user.username.trim(), event.target.password.value);
      setToken(data.access_token);
      setUser({ username: data.username, role: data.role });
      sessionStorage.setItem('soc_token', data.access_token);
      sessionStorage.setItem('soc_user', data.username);
      sessionStorage.setItem('soc_role', data.role);
      setLoginError('');
    } catch (err) {
      setLoginError(err.message || 'Could not reach API — check API URL.');
    }
  }

  function logout() {
    setToken('');
    setUser({ username: '', role: '' });
    setAuthLoading(false);
    sessionStorage.clear();
    setActiveTab('overview');
  }

  async function loadOverview() {
    if (!isLoggedIn) return;
    setOverviewLoading(true);
    try {
      const data = await apiRequest(apiBase, token, `/dashboard/stats?hours=${hours}`);
      setOverview(data);
    } catch (err) {
      setOverview({ error: err.message });
    } finally {
      setOverviewLoading(false);
    }
  }

  async function loadEvents(page = 1) {
    if (!isLoggedIn) return;
    setEventsLoading(true);
    const params = new URLSearchParams({ page, page_size: '25' });
    if (eventFilters.severity) params.append('severity', eventFilters.severity);
    if (eventFilters.source_ip) params.append('source_ip', eventFilters.source_ip);
    if (eventFilters.label) params.append('label', eventFilters.label);

    try {
      const data = await apiRequest(apiBase, token, `/events/?${params.toString()}`);
      setEvents(data);
    } catch (err) {
      setEvents({ items: [], page: 1, pages: 1, total: 0, error: err.message });
    } finally {
      setEventsLoading(false);
    }
  }

  async function loadIncidents(page = 1) {
    if (!isLoggedIn) return;
    setIncidentsLoading(true);
    const params = new URLSearchParams({ page, page_size: '20' });
    if (incidentFilters.status) params.append('status', incidentFilters.status);
    if (incidentFilters.severity) params.append('severity', incidentFilters.severity);

    try {
      const data = await apiRequest(apiBase, token, `/incidents/?${params.toString()}`);
      setIncidents(data);
    } catch (err) {
      setIncidents({ items: [], page: 1, pages: 1, total: 0, error: err.message });
    } finally {
      setIncidentsLoading(false);
    }
  }

  async function updateIncident() {
    if (!modal.incidentId) return;
    try {
      await apiRequest(apiBase, token, `/incidents/${modal.incidentId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: modal.status, assignee: modal.assignee || null, notes: modal.notes || null }),
      });
      setModal({ ...modal, open: false });
      loadIncidents(incidents.page);
    } catch (err) {
      alert('Failed to update: ' + err.message);
    }
  }

  async function lookupVt() {
    if (!vtInput.trim()) {
      setVtMessage('Enter a value to look up.');
      return;
    }
    setVtMessage('Looking up...');
    setVtResult(null);
    try {
      const result = await apiRequest(apiBase, token, `/vt/${vtType}/${encodeURIComponent(vtInput.trim())}`);
      setVtResult(result);
      setVtMessage('');
    } catch (err) {
      setVtResult(null);
      setVtMessage('Lookup failed: ' + err.message);
    }
  }

  const overviewCards = useMemo(() => {
    if (!overview || overview.error) return null;
    return [
      { label: 'Total Events', value: overview.total_events },
      { label: 'Events (window)', value: overview.events_last_24h },
      { label: 'Critical', value: overview.critical_events, type: 'crit' },
      { label: 'High', value: overview.high_events, type: 'high' },
      { label: 'Medium', value: overview.medium_events, type: 'med' },
      { label: 'Low', value: overview.low_events, type: 'low' },
      { label: 'Open Incidents', value: overview.open_incidents },
      { label: 'VT Flagged IPs', value: overview.vt_flagged_ips },
    ];
  }, [overview]);

  const timelineData = useMemo(() => {
    if (!overview || !overview.events_over_time) return null;
    const times = [...new Set(overview.events_over_time.map((row) => row.time))].sort();
    const datasets = ['low', 'medium', 'high', 'critical'].map((sev) => ({
      label: sev,
      data: times.map((t) => {
        const row = overview.events_over_time.find((item) => item.time === t && item.severity === sev);
        return row ? row.count : 0;
      }),
      borderColor: severityColors[sev],
      backgroundColor: `${severityColors[sev]}33`,
      tension: 0.3,
      fill: false,
    }));
    return {
      labels: times.map((t) => new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit' })),
      datasets,
    };
  }, [overview]);

  const attackData = useMemo(() => {
    if (!overview || !overview.top_attack_types) return null;
    const top = overview.top_attack_types.slice(0, 8);
    return {
      labels: top.map((item) => item.label),
      datasets: [{ data: top.map((item) => item.count), backgroundColor: '#3ba9ff' }],
    };
  }, [overview]);

  return (
    <div className="app-shell">
      <div className="config-bar">
        <label>API URL:</label>
        <input value={apiUrl} onChange={(event) => setApiUrl(event.target.value)} />
        <button type="button" onClick={saveApiUrl}>Save</button>
        <span className="status-text">{vtMessage}</span>
      </div>
      <header>
        <h1>SIEM Log Analysis <span>& SOC Dashboard</span></h1>
        <div className="user-box">
          <span>{user.username} ({user.role})</span>
          <button type="button" onClick={logout}>Log out</button>
        </div>
      </header>
      <nav>
        {['overview', 'events', 'incidents', 'vt'].map((tab) => (
          <button
            key={tab}
            className={tab === activeTab ? 'active' : ''}
            type="button"
            onClick={() => setActiveTab(tab)}
          >
            {tab === 'vt' ? 'VirusTotal' : tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </nav>
      <main>
        <section className={`view ${activeTab === 'overview' ? 'active' : ''}`}>
          <div className="filters">
            <select value={hours} onChange={(event) => setHours(event.target.value)}>
              <option value="1">Last 1 hour</option>
              <option value="6">Last 6 hours</option>
              <option value="24">Last 24 hours</option>
              <option value="168">Last 7 days</option>
            </select>
            <button type="button" onClick={loadOverview}>Refresh</button>
          </div>
          <div className="hero-panel">
            <h2>SIEM Log Analysis & SOC Dashboard</h2>
            <p>Python • React • VirusTotal API • MongoDB</p>
            <ul>
              <li><strong>Built a full-stack log ingestion pipeline</strong> that maps behaviors to MITRE ATT&CK, enriches events with VirusTotal reputation data, and applies correlation logic to surface high-confidence incidents while reducing false positives.</li>
              <li><strong>Monitored and troubleshot alert pipelines</strong>, resolved problem tickets, and documented process improvements to strengthen SOC L1 triage efficiency in line with incident management and response practices.</li>
            </ul>
          </div>
          <div className="cards">
            {overviewLoading && <div className="loading">Loading stats...</div>}
            {overview?.error && <div className="empty">Failed to load stats: {overview.error}</div>}
            {!overviewLoading && overviewCards?.map((card) => (
              <div key={card.label} className={`card ${card.type || ''}`}>
                <div className="num">{card.value}</div>
                <div className="lbl">{card.label}</div>
              </div>
            ))}
          </div>
          <div className="grid2">
            <div className="panel">
              <h2>Events Over Time</h2>
              {timelineData && <Line data={timelineData} options={{ responsive: true, plugins: { legend: { labels: { color: '#7c8a9c', font: { size: 10 } } } }, scales: { x: { ticks: { color: '#7c8a9c', font: { size: 9 } }, grid: { color: '#232b36' } }, y: { ticks: { color: '#7c8a9c' }, grid: { color: '#232b36' }, beginAtZero: true } } }} />}  
              {!timelineData && !overviewLoading && <div className="empty">No timeline data</div>}
            </div>
            <div className="panel">
              <h2>Top Attack Types</h2>
              {attackData && <Bar data={attackData} options={{ indexAxis: 'y', responsive: true, plugins: { legend: { display: false }, title: { display: false } }, scales: { x: { ticks: { color: '#7c8a9c' }, grid: { color: '#232b36' }, beginAtZero: true }, y: { ticks: { color: '#7c8a9c', font: { size: 10 } }, grid: { display: false } } } }} />}
              {!attackData && !overviewLoading && <div className="empty">No attack type data</div>}
            </div>
          </div>
          <div className="grid2">
            <div className="panel">
              <h2>Top Source IPs</h2>
              {overview?.top_source_ips?.length ? overview.top_source_ips.map((item) => (
                <div key={item.ip} className="ip-row"><span>{item.ip}</span><span>{item.count}</span></div>
              )) : <div className="empty">No data</div>}
            </div>
            <div className="panel">
              <h2>MITRE ATT&CK Techniques Observed</h2>
              {overview?.mitre_heatmap?.length ? overview.mitre_heatmap.map((item) => (
                <span key={item.technique_id} className="mitre-tag"><b>{item.technique_id}</b> {item.technique || ''} — {item.count}</span>
              )) : <div className="empty">No data</div>}
            </div>
          </div>
        </section>

        <section className={`view ${activeTab === 'events' ? 'active' : ''}`}>
          <div className="filters">
            <select value={eventFilters.severity} onChange={(event) => setEventFilters({ ...eventFilters, severity: event.target.value })}>
              <option value="">All severities</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
            <input value={eventFilters.source_ip} placeholder="Source IP" onChange={(event) => setEventFilters({ ...eventFilters, source_ip: event.target.value })} />
            <input value={eventFilters.label} placeholder="Label contains..." onChange={(event) => setEventFilters({ ...eventFilters, label: event.target.value })} />
            <button type="button" onClick={() => loadEvents(1)}>Filter</button>
          </div>
          <div className="panel">
            {eventsLoading && <div className="loading">Loading...</div>}
            {events.error && <div className="empty">Failed to load events: {events.error}</div>}
            {!eventsLoading && !events.error && !events.items.length && <div className="empty">No events found.</div>}
            {!eventsLoading && !events.error && events.items.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source IP</th>
                    <th>Dest IP</th>
                    <th>Protocol</th>
                    <th>Label</th>
                    <th>Severity</th>
                    <th>MITRE</th>
                  </tr>
                </thead>
                <tbody>
                  {events.items.map((eventItem) => (
                    <tr key={eventItem.id}>
                      <td>{formatTime(eventItem.timestamp)}</td>
                      <td>{eventItem.source_ip}</td>
                      <td>{eventItem.dest_ip}</td>
                      <td>{eventItem.protocol || '-'}</td>
                      <td>{eventItem.label}</td>
                      <td><Badge value={eventItem.severity} /></td>
                      <td>{eventItem.mitre_technique_id ? `${eventItem.mitre_technique_id} ${eventItem.mitre_technique || ''}` : '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <div className="pager">
              <span>Page {events.page} of {events.pages} ({events.total} total)</span>
              <button type="button" disabled={events.page <= 1} onClick={() => loadEvents(events.page - 1)}>Prev</button>
              <button type="button" disabled={events.page >= events.pages} onClick={() => loadEvents(events.page + 1)}>Next</button>
            </div>
          </div>
        </section>

        <section className={`view ${activeTab === 'incidents' ? 'active' : ''}`}>
          <div className="filters">
            <select value={incidentFilters.status} onChange={(event) => setIncidentFilters({ ...incidentFilters, status: event.target.value })}>
              <option value="">All statuses</option>
              <option value="open">open</option>
              <option value="investigating">investigating</option>
              <option value="resolved">resolved</option>
              <option value="false_positive">false_positive</option>
            </select>
            <select value={incidentFilters.severity} onChange={(event) => setIncidentFilters({ ...incidentFilters, severity: event.target.value })}>
              <option value="">All severities</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
            <button type="button" onClick={() => loadIncidents(1)}>Filter</button>
          </div>
          <div className="panel">
            {incidentsLoading && <div className="loading">Loading...</div>}
            {incidents.error && <div className="empty">Failed to load incidents: {incidents.error}</div>}
            {!incidentsLoading && !incidents.error && !incidents.items.length && <div className="empty">No incidents found.</div>}
            {!incidentsLoading && !incidents.error && incidents.items.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Confidence</th>
                    <th>Assignee</th>
                    <th>Created</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.items.map((incident) => (
                    <tr key={incident.id}>
                      <td>{incident.title}</td>
                      <td><Badge value={incident.severity} /></td>
                      <td><Badge value={incident.status} variant={incident.status} /></td>
                      <td>{Math.round((incident.confidence_score || 0) * 100)}%</td>
                      <td>{incident.assignee || '-'}</td>
                      <td>{formatTime(incident.created_at)}</td>
                      <td>
                        <button type="button" className="edit-button" onClick={() => setModal({ open: true, incidentId: incident.id, status: incident.status, assignee: incident.assignee || '', notes: incident.notes || '' })}>
                          Edit
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <div className="pager">
              <span>Page {incidents.page} of {incidents.pages} ({incidents.total} total)</span>
              <button type="button" disabled={incidents.page <= 1} onClick={() => loadIncidents(incidents.page - 1)}>Prev</button>
              <button type="button" disabled={incidents.page >= incidents.pages} onClick={() => loadIncidents(incidents.page + 1)}>Next</button>
            </div>
          </div>
        </section>

        <section className={`view ${activeTab === 'vt' ? 'active' : ''}`}>
          <div className="panel">
            <h2>VirusTotal Lookup</h2>
            <div className="vt-box">
              <input value={vtInput} placeholder="Enter IP address or domain" onChange={(event) => setVtInput(event.target.value)} />
              <select value={vtType} onChange={(event) => setVtType(event.target.value)}>
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
              </select>
              <button type="button" onClick={lookupVt}>Lookup</button>
            </div>
            <div className="status-text">{vtMessage}</div>
            {vtResult && (
              <div className="vt-result">
                {['indicator', 'indicator_type', 'malicious', 'suspicious', 'harmless', 'undetected', 'total_engines', 'reputation', 'cached'].map((field) => (
                  <div className="row" key={field}>
                    <span>{field.replace('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase())}</span>
                    <span>{String(vtResult[field])}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </main>

      {modal.open && (
        <div className="modal-bg">
          <div className="modal">
            <h3>Update Incident</h3>
            <label>Status</label>
            <select value={modal.status} onChange={(event) => setModal({ ...modal, status: event.target.value })}>
              <option value="open">open</option>
              <option value="investigating">investigating</option>
              <option value="resolved">resolved</option>
              <option value="false_positive">false_positive</option>
            </select>
            <label>Assignee</label>
            <input value={modal.assignee} onChange={(event) => setModal({ ...modal, assignee: event.target.value })} />
            <label>Notes</label>
            <textarea value={modal.notes} onChange={(event) => setModal({ ...modal, notes: event.target.value })} />
            <div className="btnrow">
              <button type="button" className="btn-cancel" onClick={() => setModal({ ...modal, open: false })}>Cancel</button>
              <button type="button" className="btn-save" onClick={updateIncident}>Save</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
