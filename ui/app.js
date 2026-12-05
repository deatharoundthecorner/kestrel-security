const $ = (selector) => document.querySelector(selector);
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[char]));
const state = {
  page: (location.hash.slice(1) || 'overview').split('/')[0],
  scans: [],
  scanId: '',
  stream: null,
  streamId: '',
  findings: [],
  dependencies: null,
  notifications: [],
  recentToastKeys: new Map(),
  resultsSort: { key: 'severity', dir: 'desc' },
  resultsSeverity: ''
};
const pageNames = {
  overview: 'Overview', 'new-assessment': 'New Assessment', results: 'Assessment Results',
  history: 'Scan History', scope: 'Targets & Scope', vulnerabilities: 'Vulnerabilities',
  recon: 'Reconnaissance', authentication: 'Authentication Testing', reports: 'Reports',
  dependencies: 'Dependency Health', settings: 'Settings', 'cli-help': 'CLI Help'
};
const severities = ['critical', 'high', 'medium', 'low', 'info'];
const stages = ['recon', 'probe', 'ports', 'discover', 'detect', 'exploit'];

function headers(withAction = false) {
  const result = {};
  const token = sessionStorage.getItem('kestrelApiToken');
  if (token) result.Authorization = `Bearer ${token}`;
  if (withAction) {
    result['Content-Type'] = 'application/json';
    result['X-Kestrel-Action'] = 'confirm';
  }
  return result;
}

async function request(path, options = {}, retried = false) {
  const response = await fetch(path, {
    ...options,
    headers: { ...headers(Boolean(options.body)), ...(options.headers || {}) }
  });
  if (response.status === 401 && !retried) {
    const token = window.prompt('Enter the local Kestrel dashboard API token:');
    if (token) {
      sessionStorage.setItem('kestrelApiToken', token);
      return request(path, options, true);
    }
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const detail = (await response.json()).detail;
      if (typeof detail === 'string') message = detail;
      else if (Array.isArray(detail)) {
        message = detail.map((issue) => {
          const field = Array.isArray(issue.loc)
            ? issue.loc.filter((part) => part !== 'body').join('.')
            : '';
          const reason = typeof issue.msg === 'string' ? issue.msg : 'Invalid input';
          return field ? `${field}: ${reason}` : reason;
        }).join('; ');
      }
    } catch { /* non-JSON */ }
    throw new Error(message);
  }
  return response;
}

async function get(path) { return (await request(path)).json(); }
async function mutate(path, method, data) {
  return (await request(path, { method, body: JSON.stringify(data) })).json();
}

function updateNotifBadge() {
  const badge = $('#notif-badge');
  if (!badge) return;
  const count = state.notifications.length;
  badge.textContent = String(count > 99 ? '99+' : count);
  badge.hidden = count === 0;
}

function updateToastControls() {
  const controls = $('#toast-controls');
  const region = $('#toast-region');
  if (controls && region) controls.hidden = region.children.length === 0;
}

function clearToasts() {
  const region = $('#toast-region');
  if (region) region.innerHTML = '';
  updateToastControls();
}

function toast(message, error = false, details = '') {
  const key = `${error ? 'err' : 'ok'}:${message}`;
  const now = Date.now();
  const lastSeen = state.recentToastKeys.get(key) || 0;
  if (now - lastSeen < 5000) return;
  state.recentToastKeys.set(key, now);

  state.notifications.unshift({
    id: `${now}-${Math.random().toString(16).slice(2, 6)}`,
    time: new Date().toISOString(),
    message: String(message),
    error: Boolean(error),
    details: details ? String(details) : ''
  });
  if (state.notifications.length > 50) state.notifications.length = 50;
  updateNotifBadge();

  const region = $('#toast-region');
  if (!region) return;
  while (region.children.length >= 3) region.firstElementChild.remove();

  const node = document.createElement('div');
  node.className = `toast${error ? ' error' : ''}`;
  node.innerHTML = `<div>${esc(message)}</div>${details ? `<details class="toast-details"><summary>Technical details</summary><pre>${esc(details)}</pre></details>` : ''}`;
  region.append(node);
  updateToastControls();
  window.setTimeout(() => {
    node.remove();
    updateToastControls();
  }, error ? 7000 : 4500);
}

function showNotificationHistory() {
  const items = state.notifications;
  const body = items.length
    ? items.map((n) => `<div class="detail-section"><div class="detail-label">${esc(date(n.time))} · ${n.error ? 'ERROR' : 'INFO'}</div>
      <div class="detail-value">${esc(n.message)}${n.details ? `<details class="toast-details"><summary>Technical details</summary><pre>${esc(n.details)}</pre></details>` : ''}</div></div>`).join('')
    : empty('No notifications recorded in this session.');
  modal(`<div class="detail-panel"><h2 class="detail-title">Notification history</h2>${body}</div>`,
    '<button class="button button-small" id="clear-notif-history">Clear history</button>',
    'Notification history');
  $('#clear-notif-history')?.addEventListener('click', () => {
    state.notifications = [];
    updateNotifBadge();
    closeModal();
  });
}

function date(value) {
  if (!value) return '—';
  const parsed = new Date(value);
  return Number.isNaN(parsed.valueOf()) ? esc(value) : parsed.toLocaleString();
}

function pageHeading(title, subtitle, action = '') {
  return `<div class="page-heading"><div><div class="eyebrow">Assessment workspace</div>
    <h1>${esc(title)}</h1><p class="subtitle">${esc(subtitle)}</p></div>${action}</div>`;
}

function statusBadge(status) {
  return `<span class="status-badge ${esc(status)}">${esc(status)}</span>`;
}

function severityBadge(severity) {
  const value = String(severity || 'info').toLowerCase();
  return `<span class="severity-badge ${esc(value)}">${esc(value)}</span>`;
}

function empty(message, symbol = '◇') {
  return `<div class="empty-state"><div class="empty-icon">${symbol}</div>${esc(message)}</div>`;
}

function scansTable(scans, selectable = false) {
  if (!scans.length) return empty('No assessments recorded yet.');
  return `<div class="table-wrap"><table class="table-clickable"><thead><tr>
    <th>Assessment &amp; Target</th><th>Mode</th><th>Status</th><th>Date</th><th>Duration</th><th>Findings</th><th>Actions</th>
    </tr></thead><tbody>${scans.map((scan) => `<tr data-scan="${esc(scan.id)}">
      <td><strong>${esc(scan.program || 'Assessment')}</strong><div class="mono">${esc(scan.target_url || scan.id)}</div></td>
      <td><span class="tag">${esc(String(scan.assessment_mode || 'full').toUpperCase())}</span></td>
      <td>${statusBadge(scan.status)}</td>
      <td>${date(scan.started || scan.created)}</td>
      <td>${scan.duration_seconds == null ? '—' : `${Number(scan.duration_seconds).toFixed(1)}s`}</td>
      <td>${scan.counts?.total ?? '—'}</td>
      <td class="report-links"><a class="button button-small" href="#results/${esc(scan.id)}">View Results</a>
        <button class="button button-small" data-report="${esc(scan.id)}" data-format="pdf" type="button">Download Report</button></td>
    </tr>`).join('')}</tbody></table></div>`;
}

async function loadScans() {
  state.scans = await get('/api/scans');
  const select = $('#active-scan');
  const current = state.scanId || select.value;
  select.innerHTML = state.scans.length
    ? state.scans.map((scan) => `<option value="${esc(scan.id)}">${esc(scan.program || scan.id)} · ${esc(scan.status)}</option>`).join('')
    : '<option value="">No assessments</option>';
  if (state.scans.some((scan) => scan.id === current)) state.scanId = current;
  else state.scanId = state.scans[0]?.id || '';
  select.value = state.scanId;
}

function severityChart(distribution = {}) {
  const max = Math.max(1, ...severities.map((name) => distribution[name] || 0));
  return `<div class="severity-list">${severities.map((name) => {
    const count = distribution[name] || 0;
    const width = count ? Math.max(3, count / max * 100) : 0;
    return `<div class="severity-row"><span class="severity-label"><i class="severity-dot ${name}-bg"></i>${name.toUpperCase()}</span>
      <div class="bar-track"><div class="bar-fill ${name}-bg" style="width:${width}%"></div></div>
      <span class="severity-count">${count}</span></div>`;
  }).join('')}</div>`;
}

function findingClassification(item) {
  if (item.severity === 'info') return 'Informational';
  if (['headers', 'hsts', 'cookies', 'methods'].includes(item.source)) return 'Configuration observation';
  return 'Confirmed finding';
}

function findingRows(findings) {
  if (!findings.length) return empty('No findings match this assessment or filter.');
  return `<div class="table-wrap"><table class="table-clickable"><thead><tr>
    <th>Finding</th><th>Severity</th><th>Target</th><th>Risk</th><th>Status</th><th>Detected</th>
    </tr></thead><tbody>${findings.map((item) => `<tr data-finding="${esc(item.id)}">
      <td><strong>${esc(item.title)}</strong><div class="mono">${esc(item.source || '')} · ${esc(findingClassification(item))}</div></td>
      <td>${severityBadge(item.severity)}</td><td>${esc(item.host)}</td>
      <td>${Number(item.score || 0).toFixed(1)}</td><td>${esc(item.status)}</td>
      <td>${date(item.created)}</td></tr>`).join('')}</tbody></table></div>`;
}

function bindFindingRows() {
  document.querySelectorAll('[data-finding]').forEach((row) => {
    row.addEventListener('click', () => showFinding(row.dataset.finding));
  });
}

async function showFinding(id) {
  try {
    const finding = await get(`/api/findings/${encodeURIComponent(id)}`);
    const classification = findingClassification(finding);
    const impact = classification === 'Configuration observation'
      ? 'Weakens defense-in-depth browser or transport protections; exploitability depends on application context.'
      : 'May expose sensitive data or weaken application security controls if left unaddressed.';
    const limitations = classification === 'Configuration observation'
      ? 'Passive header/attribute check only; does not prove an active exploit path.'
      : 'Automated non-intrusive detection; manual verification is recommended before remediation sign-off.';
    const content = `<div class="detail-panel"><div class="status-line">${severityBadge(finding.severity)}<span class="tag">${esc(finding.source)}</span><span class="tag">${esc(classification)}</span></div>
      <h2 class="detail-title">${esc(finding.title)}</h2>
      ${detail('Affected URL or resource', finding.url || finding.host)}
      ${detail('Verification status', finding.status)}
      ${detail('Detection method', finding.source || 'Built-in check')}
      ${detail('Confidence', `${Math.round((finding.confidence || 0) * 100)}%`)}
      ${finding.cvss == null ? '' : detail('CVSS', finding.cvss)}
      ${detail('Description', finding.description || 'No description supplied by detection source.')}
      ${detail('Evidence', finding.evidence || 'No evidence available.')}
      ${detail('Potential impact', impact)}
      ${detail('Recommended remediation', finding.remediation || 'Review the affected component and apply vendor guidance.')}
      ${detail('Relevant reference', finding.cve || finding.template_id || 'None applicable')}
      ${detail('Limitations', limitations)}</div>`;
    modal(content, `<button class="button button-small" data-status="reviewed">Mark reviewed</button>
      <button class="button button-small" data-status="accepted_risk">Accept risk</button>
      <button class="button button-small button-danger" data-status="false_positive">False positive</button>`);
    document.querySelectorAll('[data-status]').forEach((button) => {
      button.addEventListener('click', async () => {
        try {
          await mutate(`/api/findings/${id}`, 'PATCH', { status: button.dataset.status });
          closeModal();
          toast(`Finding marked ${button.dataset.status.replace('_', ' ')}.`);
          await renderPage();
        } catch (error) { toast(error.message, true); }
      });
    });
  } catch (error) { toast(error.message, true); }
}

function detail(label, value) {
  return `<div class="detail-section"><div class="detail-label">${esc(label)}</div>
    <div class="detail-value">${esc(value)}</div></div>`;
}

function modal(content, actions = '', title = 'Finding detail') {
  closeModal();
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<section class="modal-card"><div class="modal-head"><h2>${esc(title)}</h2>
    <button class="icon-button" data-close aria-label="Close">×</button></div>
    <div class="modal-body">${content}</div><div class="modal-actions">${actions}</div></section>`;
  document.body.append(overlay);
  overlay.addEventListener('click', (event) => {
    if (event.target === overlay || event.target.closest('[data-close]')) closeModal();
  });
}

function closeModal() { document.querySelector('.modal-overlay')?.remove(); }

async function renderOverview() {
  const data = await get('/api/dashboard');
  const critical = data.severity.critical || 0;
  const high = data.severity.high || 0;
  $('#page-content').innerHTML = `${pageHeading('Security overview', 'Live assessment activity and findings stored in your local Kestrel database.',
    '<a class="button button-primary" href="#new-assessment">＋ New assessment</a>')}
    <div class="metrics-grid">
      ${metric('Total assessments', data.assessments, 'Recorded in local history')}
      ${metric('Discovered targets', data.targets, 'Unique in-scope hosts')}
      ${metric('Open findings', data.findings, 'Excludes false positives and fixed issues', 'metric-accent')}
      ${metric('Critical findings', critical, `${high} high severity`, 'metric-critical')}
    </div>
    <div class="dashboard-grid">
      <section class="card"><div class="card-head"><div><h2 class="card-title">Severity distribution</h2>
        <div class="card-note">Current finding records across all assessments</div></div><a class="button button-small" href="#vulnerabilities">View findings</a></div>
        <div class="card-body">${severityChart(data.severity)}</div></section>
      <section class="card"><div class="card-head"><div><h2 class="card-title">Latest assessments</h2>
        <div class="card-note">Most recently created scans</div></div><a class="button button-small" href="#history">History</a></div>
        ${scansTable(data.recent_scans)}</section>
    </div>
    <section class="card"><div class="card-head"><div><h2 class="card-title">Latest findings</h2>
      <div class="card-note">Finding evidence is stored locally</div></div></div>
      ${findingRows(data.recent_findings)}</section>`;
  bindFindingRows();
  bindScanRows();
  bindReportButtons();
}

function metric(label, value, note, accent = '') {
  const numericValue = Number(value);
  const displayValue = Number.isFinite(numericValue)
    ? numericValue.toLocaleString()
    : String(value ?? '—');
  return `<article class="card metric ${accent}"><div class="metric-label">${esc(label)}</div>
    <div class="metric-value">${esc(displayValue)}</div>
    <div class="metric-foot">${esc(note)}</div></article>`;
}

function bindScanRows() {
  document.querySelectorAll('[data-scan]').forEach((row) => {
    row.addEventListener('click', () => {
      state.scanId = row.dataset.scan;
      $('#active-scan').value = state.scanId;
      watchScan(state.scanId);
      toast(`Selected assessment ${state.scanId}.`);
    });
  });
}

async function renderNewAssessment() {
  const modePresets = {
    basic: ['probe', 'detect'],
    authenticated: ['probe', 'detect'],
    lab: ['recon', 'probe', 'ports', 'discover', 'detect']
  };
  let caps = null;
  let profiles = [];
  try { [caps, profiles] = await Promise.all([get('/api/system/capabilities'), get('/api/auth-profiles')]); }
  catch { caps = null; profiles = []; }
  const intrusiveAllowed = Boolean(caps?.intrusive_mode?.enabled);
  const exploitAllowed = Boolean(caps?.exploit_stage?.enabled);
  const authReady = profiles.length > 0;
  const intrusiveReason = caps?.intrusive_mode?.reason || 'Requires KESTREL_INTRUSIVE=true on the server.';
  const exploitReason = caps?.exploit_stage?.reason || 'Requires KESTREL_INTRUSIVE=true and sqlmap or dalfox.';
  const authzReason = caps?.authenticated_authz?.reason || 'Create an approved authentication profile first.';

  $('#page-content').innerHTML = `${pageHeading('New assessment', 'Select an assessment mode and assess an authorized target URL.')}
    <section class="card"><div class="card-head"><div><h2 class="card-title">1. Assessment mode</h2>
      <div class="card-note">Choose the workflow appropriate for your target and authorization level.</div></div></div>
      <div class="card-body"><div class="mode-grid">
        <label class="mode-card selected" data-mode-card="basic">
          <input type="radio" name="mode_pick" value="basic" checked>
          <div class="mode-head"><strong>Basic Assessment</strong><span class="status-badge completed">Available</span></div>
          <div class="mode-desc">Safe, non-intrusive built-in HTTP probing, TLS, headers, cookies, CORS, and disclosure checks.</div>
          <div class="mode-meta"><strong>Requires:</strong> Authorized URL (+ CIDR for local/private). <strong>Limits:</strong> Unauthenticated; no external tools required.</div>
        </label>
        <label class="mode-card ${authReady ? '' : 'is-disabled'}" data-mode-card="authenticated" title="${esc(authzReason)}">
          <input type="radio" name="mode_pick" value="authenticated" ${authReady ? '' : 'disabled'}>
          <div class="mode-head"><strong>Authenticated Assessment</strong><span class="status-badge ${authReady ? 'completed' : 'unavailable_dependency'}">${authReady ? `${profiles.length} profile(s)` : 'Profile required'}</span></div>
          <div class="mode-desc">Built-in checks plus multi-identity authorization testing (IDOR, privilege escalation, JWT, token quality, unauth access).</div>
          <div class="mode-meta"><strong>Requires:</strong> Approved test-account profile in OS vault. ${authReady ? '' : '<a href="#authentication">Create profile →</a>'}</div>
        </label>
        <label class="mode-card" data-mode-card="lab">
          <input type="radio" name="mode_pick" value="lab">
          <div class="mode-head"><strong>Controlled Security Research Lab</strong><span class="status-badge ${intrusiveAllowed ? 'partially_completed' : 'skipped'}">${intrusiveAllowed ? 'Lab intrusive enabled' : 'Non-intrusive only'}</span></div>
          <div class="mode-desc">Full pipeline including optional external scanners (recon, ports, discovery) and gated intrusive/exploit validation.</div>
          <div class="mode-meta"><strong>Requires:</strong> Controlled lab target; intrusive/exploit requires <code>KESTREL_INTRUSIVE=true</code> and installed binaries.</div>
        </label>
      </div></div></section>

    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">2. Assessment configuration</h2>
      <div class="card-note">Only the submitted website origin (or selected profile scope) is authorized. Redirects and DNS results are validated.</div></div></div>
      <div class="card-body"><form id="assessment-form" class="form-grid">
        <input type="hidden" name="assessment_mode" id="assessment-mode" value="basic">
        <label class="form-field"><span class="form-label">Assessment name</span>
          <input class="field" name="assessment_name" maxlength="120" placeholder="Optional; defaults to target host"></label>
        <label class="form-field"><span class="form-label">Target website URL</span>
          <input class="field" type="url" name="target_url" required maxlength="2048" placeholder="https://example.com"></label>
        <label class="form-field full" id="auth-profile-wrap" hidden><span class="form-label">Approved authentication profile</span>
          <select class="field" name="auth_profile_id" id="auth-profile-select">
            <option value="">Select an approved profile…</option>
            ${profiles.map((p) => `<option value="${esc(p.id)}" data-cidrs="${esc((p.allow_cidrs || []).join(', '))}">${esc(p.name)} (${p.sessions.length} role(s) · allow: ${esc((p.allow || []).join(', '))})</option>`).join('')}
          </select>
          <span class="form-hint">Secrets stay in the OS credential vault; only masked <code>keyring://</code> references are used during execution.</span></label>
        <label class="form-field full"><span class="form-label">Authorized private IP ranges (optional)</span>
          <input class="field" name="allow_cidrs" id="allow-cidrs-input" maxlength="2048" placeholder="127.0.0.1/32 or 10.20.0.0/16"></label>
        <div class="form-field full"><label class="check-card"><input type="checkbox" id="authorization-checkbox" required>
          I own this website or have explicit authorization to assess it.</label>
          <span class="form-hint">Private, loopback, and reserved addresses require a matching CIDR here. Leave blank for public websites.</span></div>
        <div class="form-field full"><span class="form-label">Pipeline stages</span>
          <div class="check-grid">${stages.map((stage) => {
            const isExploit = stage === 'exploit';
            const disabled = isExploit && !exploitAllowed;
            const tip = isExploit ? exploitReason : `Run ${stage} stage`;
            return `<label class="check-card ${disabled ? 'is-disabled' : ''}" title="${esc(tip)}"><input type="checkbox" name="stages" value="${stage}" ${modePresets.basic.includes(stage) ? 'checked' : ''} ${disabled ? 'disabled' : ''}>${stage}${isExploit && disabled ? ' (gated)' : ''}</label>`;
          }).join('')}</div>
          <span class="form-hint">${!exploitAllowed ? esc(exploitReason) : 'Select stages for the chosen assessment mode.'}</span></div>
        <div class="form-field full">
          <label class="check-card ${!intrusiveAllowed ? 'is-disabled' : ''}" title="${esc(intrusiveReason)}">
            <input type="checkbox" id="intrusive-checkbox" ${!intrusiveAllowed ? 'disabled' : ''}>Enable intrusive tests ${!intrusiveAllowed ? '(disabled by server policy)' : ''}
          </label>
          <div class="danger-notice">${esc(intrusiveReason)} Leaving intrusive tests unchecked still runs all safe non-intrusive checks.</div>
        </div>
        <div class="form-field full"><button class="button button-primary" type="submit">Start authorized assessment</button></div>
      </form></div></section>`;

  const selectMode = (mode) => {
    $('#assessment-mode').value = mode;
    document.querySelectorAll('[data-mode-card]').forEach((c) => c.classList.toggle('selected', c.dataset.modeCard === mode));
    const targetStages = modePresets[mode] || modePresets.basic;
    document.querySelectorAll('input[name="stages"]').forEach((box) => {
      if (!box.disabled) box.checked = targetStages.includes(box.value);
    });
    const authWrap = $('#auth-profile-wrap');
    if (authWrap) authWrap.hidden = mode !== 'authenticated';
  };
  document.querySelectorAll('input[name="mode_pick"]').forEach((radio) => {
    radio.addEventListener('change', (e) => selectMode(e.target.value));
  });
  $('#auth-profile-select')?.addEventListener('change', (e) => {
    const opt = e.target.selectedOptions[0];
    if (opt?.dataset.cidrs && !$('#allow-cidrs-input').value.trim()) {
      $('#allow-cidrs-input').value = opt.dataset.cidrs;
    }
  });
  const intrusive = $('#intrusive-checkbox');
  intrusive?.addEventListener('change', () => {
    if (intrusive.checked && !window.confirm('Intrusive tests may change application data, trigger alerts, or affect availability. Proceed only with explicit authorization. Continue?')) intrusive.checked = false;
  });
  $('#assessment-form').addEventListener('submit', startAssessment);
}

async function startAssessment(event) {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const mode = String(form.get('assessment_mode') || 'basic');
  const profileId = String(form.get('auth_profile_id') || '').trim() || null;
  const requestBody = {
    assessment_name: String(form.get('assessment_name') || '').trim() || null,
    target_url: String(form.get('target_url') || '').trim(),
    assessment_mode: mode,
    ...(profileId && mode === 'authenticated' ? { auth_profile_id: profileId } : {}),
    authorization_confirmed: $('#authorization-checkbox').checked,
    allow_cidrs: String(form.get('allow_cidrs') || '').split(/[\s,]+/).filter(Boolean),
    stages: form.getAll('stages'),
    intrusive: $('#intrusive-checkbox').checked,
    confirm_intrusive: $('#intrusive-checkbox').checked
  };
  if (!requestBody.authorization_confirmed) { toast('Confirm that you own or are authorized to assess this website.', true); return; }
  if (mode === 'authenticated' && !requestBody.auth_profile_id) { toast('Select an approved authentication profile.', true); return; }
  if (!requestBody.stages.length) { toast('Select at least one stage.', true); return; }
  if (requestBody.stages.includes('exploit') && !requestBody.intrusive) {
    toast('The exploit stage requires enabling intrusive tests and explicit authorization.', true);
    return;
  }
  try {
    const scan = await mutate('/api/scans', 'POST', requestBody);
    await loadScans();
    state.scanId = scan.id;
    $('#active-scan').value = scan.id;
    toast(`Assessment ${scan.id} queued.`);
    location.hash = '#history';
    watchScan(scan.id);
  } catch (error) { toast(error.message, true); }
}

async function renderHistory() {
  const scans = await get('/api/scans');
  state.scans = scans;
  const selected = scans.find((scan) => scan.id === state.scanId);
  const actions = selected && ['pending', 'running'].includes(selected.status)
    ? '<button class="button button-danger" id="cancel-scan">Stop active scan</button>' : '';
  $('#page-content').innerHTML = `${pageHeading('Scan history', 'Assessment lifecycle and scanner progress persisted by Kestrel.', '<a class="button button-primary" href="#new-assessment">＋ New assessment</a>')}
    ${selected && ['pending', 'running'].includes(selected.status) ? liveCard(selected) : ''}
    <section class="card"><div class="card-head"><div><h2 class="card-title">Assessments</h2><div class="card-note">${scans.length} recorded assessments</div></div>
      <div class="toolbar"><input class="search-input" id="history-search" placeholder="Filter by target or ID">
        <select class="filter-select" id="history-status"><option value="">All statuses</option>
          <option value="completed">completed</option><option value="partially_completed">partially_completed</option>
          <option value="running">running</option><option value="failed">failed</option>
          <option value="cancelled">cancelled</option><option value="unavailable_dependency">unavailable_dependency</option></select>${actions}</div></div>
      <div id="history-table">${scansTable(scans)}</div></section>
    ${selected ? `<section class="card" style="margin-top:14px"><div class="card-head"><h2 class="card-title">Selected assessment</h2>
      <span class="mono">${esc(selected.id)}</span></div><div class="card-body">
      <div class="toolbar">${statusBadge(selected.status)}<span class="tag">${esc(selected.program)}</span>
        <span class="tag">Stages: ${esc(selected.stages)}</span><span class="tag">Intrusive: ${selected.intrusive ? 'yes' : 'no'}</span>
        <span class="tag">Started ${date(selected.started || selected.created)}</span>
        <span class="tag">${selected.duration_seconds == null ? 'Duration pending' : `${Number(selected.duration_seconds).toFixed(1)}s`}</span></div>
      ${selected.error ? `<div class="dependency-error" style="margin:10px 0">${esc(selected.error)}</div>` : ''}
      ${selected.counts?.total === 0 && !['pending', 'running'].includes(selected.status) ? '<div class="form-hint" style="margin:8px 0">No findings were recorded by the executed checks. This reflects only the checks that ran and does not classify the target as completely secure.</div>' : ''}
      <div class="report-links">
        <a class="button button-primary button-small" href="#results/${esc(selected.id)}">View Results</a>
        <button class="button button-small" data-report="${esc(selected.id)}" data-format="pdf">Download PDF</button>
        <button class="button button-small" data-report="${esc(selected.id)}" data-format="html">HTML Report</button>
        <button class="button button-small" data-report="${esc(selected.id)}" data-format="sarif">SARIF</button></div></div></section>
      ${executionResults(selected)}` : ''}`;
  const filterHistory = () => {
    const q = ($('#history-search')?.value || '').toLowerCase();
    const st = $('#history-status')?.value || '';
    const filtered = scans.filter((s) =>
      (!st || s.status === st) && `${s.program} ${s.id} ${s.scope_file}`.toLowerCase().includes(q)
    );
    $('#history-table').innerHTML = scansTable(filtered);
    bindScanRows();
    bindReportButtons();
  };
  $('#history-search')?.addEventListener('input', filterHistory);
  $('#history-status')?.addEventListener('change', filterHistory);
  bindScanRows();
  bindReportButtons();
  $('#cancel-scan')?.addEventListener('click', cancelSelectedScan);
}

function liveCard(scan) {
  const percent = scan.total_tasks ? Math.min(100, scan.completed_tasks / scan.total_tasks * 100) : 0;
  const progressText = scan.total_tasks
    ? `${scan.completed_tasks} / ${scan.total_tasks} adapter tasks in ${scan.current_stage || 'queued'}`
    : `Current stage: ${scan.current_stage || 'Preparing'}`;
  return `<div class="scan-live" style="margin-bottom:14px"><i class="live-symbol"></i><div class="live-meta">
    <div class="live-title">Assessment ${esc(scan.id)} · ${esc(scan.status)}</div>
    <div class="live-subtitle">${esc(progressText)}</div>
    <div class="progress-track"><span style="width:${percent}%"></span></div></div>
    <button class="button button-danger button-small" id="cancel-live">Cancel</button></div>`;
}

function executionResults(scan) {
  const stages = Object.entries(scan.stage_results || {});
  const scanners = Object.values(scan.scanner_results || {});
  return `<section class="dashboard-grid equal execution-grid">
    <article class="card"><div class="card-head"><div><h2 class="card-title">Stage outcomes</h2>
      <div class="card-note">A stage is complete only when all its tasks succeed.</div></div></div>
      ${stages.length ? `<div class="table-wrap"><table><thead><tr><th>Stage</th><th>Status</th><th>Tasks</th></tr></thead><tbody>
      ${stages.map(([name, result]) => `<tr><td>${esc(name)}</td><td>${statusBadge(result.status)}</td>
        <td>${Number(result.completed_tasks || 0)} / ${Number(result.total_tasks || 0)}</td></tr>`).join('')}
      </tbody></table></div>` : empty('Stage execution has not started.')}</article>
    <article class="card"><div class="card-head"><div><h2 class="card-title">Scanner outcomes</h2>
      <div class="card-note">Real adapter execution, dependency, and failure results.</div></div></div>
      ${scanners.length ? `<div class="table-wrap"><table><thead><tr><th>Scanner</th><th>Status</th><th>Version</th><th>Runs</th><th>Results</th></tr></thead><tbody>
      ${scanners.map((scanner) => `<tr><td><strong>${esc(scanner.name)}</strong>
        ${scanner.error ? `<div class="dependency-error">${esc(scanner.error)}</div>` : ''}
        ${scanner.path ? `<div class="mono">${esc(scanner.path)}</div>` : ''}</td>
        <td>${statusBadge(scanner.status)}</td><td>${esc(scanner.version || '—')}</td>
        <td>${Number(scanner.successful || 0)} passed · ${Number(scanner.failed || 0)} failed · ${Number(scanner.unavailable || 0)} missing</td>
        <td>${Number(scanner.result_count || 0)}</td></tr>`).join('')}
      </tbody></table></div>` : empty('No scanner adapters were required for this assessment.')}</article>
  </section>`;
}

async function cancelSelectedScan() {
  if (!state.scanId || !window.confirm('Cancel this assessment? Running tool processes will be asked to stop.')) return;
  try {
    await mutate(`/api/scans/${encodeURIComponent(state.scanId)}/cancel`, 'POST', {});
    toast('Cancellation requested.');
    await renderPage();
  } catch (error) { toast(error.message, true); }
}

async function renderScope() {
  if (!state.scanId) return renderNoScan('Targets & Scope');
  const [scope, assets, status] = await Promise.all([
    get(`/api/scans/${encodeURIComponent(state.scanId)}/scope`),
    get(`/api/scans/${encodeURIComponent(state.scanId)}/targets`),
    get(`/api/scans/${encodeURIComponent(state.scanId)}/status`)
  ]);
  $('#page-content').innerHTML = `${pageHeading('Targets & scope', 'Authorized target rules and assets observed during the selected scan.')}
    <div class="dashboard-grid equal">
      <section class="card"><div class="card-head"><div><h2 class="card-title">Configured scope</h2><div class="card-note">${esc(scope.program)}</div></div>${statusBadge(status.status)}</div>
        <div class="card-body"><div class="detail-section"><div class="detail-label">Allow</div><div class="detail-value">${scope.allow.map(esc).join('<br>') || 'No domain allow list'}</div></div>
        <div class="detail-section"><div class="detail-label">Deny</div><div class="detail-value">${scope.deny.map(esc).join('<br>') || 'None'}</div></div>
        <div class="detail-section"><div class="detail-label">Authorized CIDR ranges</div><div class="detail-value">${scope.allow_cidrs.map(esc).join('<br>') || 'No private CIDR authorization'}</div></div>
        <div class="detail-section"><div class="detail-label">Authentication profiles</div><div class="detail-value">${scope.identities.length} profiles; credential values are never shown.</div></div></div></section>
      <section class="card"><div class="card-head"><div><h2 class="card-title">Observed assets</h2><div class="card-note">${assets.length} real discovered target records</div></div></div>
        <div class="card-body"><div class="asset-grid">${assets.length ? assets.map(asset => `<article class="asset-card"><div class="asset-host">${esc(asset.host)}</div>
          <div class="asset-meta">${esc(asset.scheme || '')}${asset.port ? `:${asset.port}` : ''}${esc(asset.path || '')}</div><div class="asset-meta">Source: ${esc(asset.source)}</div></article>`).join('') : empty('No target records available yet.')}</div></div></section>
    </div>`;
}

function renderNoScan(title) {
  $('#page-content').innerHTML = `${pageHeading(title, 'Select an assessment to inspect stored results.')}
    <section class="card">${empty('No assessment is selected. Start a new URL assessment or select one from history.', '⌖')}
      <div class="card-body" style="text-align:center"><a class="button button-primary" href="#new-assessment">Create assessment</a></div></section>`;
}

async function renderVulnerabilities() {
  const initialQuery = state.scanId ? `?scan=${encodeURIComponent(state.scanId)}` : '';
  const [findings, scans] = await Promise.all([
    get(`/api/findings${initialQuery}`),
    state.scans.length ? Promise.resolve(state.scans) : get('/api/scans')
  ]);
  state.findings = findings;
  const scanOptions = scans.map((scan) => `<option value="${esc(scan.id)}" ${scan.id === state.scanId ? 'selected' : ''}>${esc(scan.program || scan.id)}</option>`).join('');
  $('#page-content').innerHTML = `${pageHeading('Vulnerability management', 'Actual scanner findings with evidence, remediation, and triage state.')}
    <section class="card"><div class="card-body"><div class="toolbar">
      <select class="filter-select" id="filter-severity"><option value="">All severities</option>${severities.map(s => `<option value="${s}">${s.toUpperCase()}</option>`).join('')}</select>
      <select class="filter-select" id="filter-status"><option value="">All statuses</option>${['open','reviewed','accepted_risk','false_positive','fixed'].map(s=>`<option value="${s}">${s.replace('_',' ')}</option>`).join('')}</select>
      <select class="filter-select" id="filter-scan"><option value="">All assessments</option>${scanOptions}</select>
      <select class="filter-select" id="filter-domain"><option value="">All domains</option>${[...new Set(findings.map(item=>item.host))].sort().map(host=>`<option value="${esc(host)}">${esc(host)}</option>`).join('')}</select>
      <select class="filter-select" id="filter-category"><option value="">All categories</option>${[...new Set(findings.map(item=>item.source).filter(Boolean))].sort().map(source=>`<option value="${esc(source)}">${esc(source)}</option>`).join('')}</select>
      <input class="search-input" id="finding-search" placeholder="Filter title, host or category">
      </div><div id="finding-table">${findingRows(findings)}</div></div></section>`;
  const apply = async () => {
    const search = $('#finding-search').value.toLowerCase();
    const query = new URLSearchParams();
    if ($('#filter-scan').value) query.set('scan', $('#filter-scan').value);
    if ($('#filter-severity').value) query.set('severity', $('#filter-severity').value);
    if ($('#filter-status').value) query.set('status', $('#filter-status').value);
    if ($('#filter-category').value) query.set('category', $('#filter-category').value);
    const data = await get(`/api/findings?${query}`);
    const visible = data.filter((item) =>
      (!$('#filter-domain').value || item.host === $('#filter-domain').value) &&
      `${item.title} ${item.host} ${item.source}`.toLowerCase().includes(search));
    $('#finding-table').innerHTML = findingRows(visible);
    bindFindingRows();
  };
  ['filter-severity', 'filter-status', 'filter-scan', 'filter-domain', 'filter-category'].forEach(id => $(`#${id}`).addEventListener('change', apply));
  $('#finding-search').addEventListener('input', apply);
  bindFindingRows();
}

async function renderRecon() {
  if (!state.scanId) return renderNoScan('Reconnaissance');
  const [assets, scan] = await Promise.all([
    get(`/api/scans/${encodeURIComponent(state.scanId)}/targets`),
    get(`/api/scans/${encodeURIComponent(state.scanId)}/status`)
  ]);
  $('#page-content').innerHTML = `${pageHeading('Reconnaissance', 'Subdomains, probed services, ports, and discovered endpoints recorded by existing adapters.')}
    <section class="card"><div class="card-head"><div><h2 class="card-title">Observed in-scope assets</h2>
      <div class="card-note">Scan ${esc(state.scanId)} · stage ${esc(scan.current_stage || '—')}</div></div>${statusBadge(scan.status)}</div>
      <div class="card-body"><div class="asset-grid">${assets.length ? assets.map(asset => `<article class="asset-card">
        <div class="asset-host">${esc(asset.host)}</div><div class="asset-meta">${esc(asset.scheme || '')}${asset.port ? `:${asset.port}` : ''}${esc(asset.path || '')}</div>
        <div class="asset-meta">Observed by ${esc(asset.source)}</div></article>`).join('') : empty('No assets have been discovered for this scan yet.')}</div></div></section>`;
}

async function renderAuthentication() {
  const profiles = await get('/api/auth-profiles');
  let scope = null;
  let checks = [];
  if (state.scanId) {
    try {
      const [sc, allFindings] = await Promise.all([
        get(`/api/scans/${encodeURIComponent(state.scanId)}/scope`),
        get(`/api/findings?scan=${encodeURIComponent(state.scanId)}`)
      ]);
      scope = sc;
      checks = allFindings.filter(item => /authz|jwt|token|idor|privilege|unauth|mass/i.test(`${item.source} ${item.title}`));
    } catch { scope = null; }
  }

  const roleRowHtml = (name = '', level = 1, header = 'Cookie') => `<div class="role-row">
    <input class="field" data-role-name placeholder="Role (e.g. alice)" value="${esc(name)}" required maxlength="64">
    <select class="field" data-role-level>
      <option value="0" ${level === 0 ? 'selected' : ''}>0 · Anonymous</option>
      <option value="1" ${level === 1 ? 'selected' : ''}>1 · Standard User</option>
      <option value="2" ${level === 2 ? 'selected' : ''}>2 · Admin</option>
    </select>
    <input class="field" data-role-header placeholder="Header (e.g. Cookie)" value="${esc(header)}" maxlength="64">
    <input class="field" type="password" data-role-secret placeholder="Secret value (stored in OS vault)" maxlength="4096">
    <button class="button button-small button-danger" type="button" data-remove-role>Remove</button>
  </div>`;

  $('#page-content').innerHTML = `${pageHeading('Authentication profiles & testing', 'Manage approved test-account profiles using OS credential-vault references.')}
    <div class="dashboard-grid equal">
      <section class="card"><div class="card-head"><div><h2 class="card-title">Create approved test-account profile</h2>
        <div class="card-note">Secrets are written directly to the OS credential vault; SQLite stores only masked keyring:// references.</div></div></div>
        <div class="card-body"><form id="auth-profile-form" class="form-grid">
          <label class="form-field"><span class="form-label">Profile name</span>
            <input class="field" name="name" required maxlength="80" placeholder="e.g. local-rbac-lab"></label>
          <label class="form-field"><span class="form-label">Authorized target hosts</span>
            <input class="field" name="allow" required placeholder="127.0.0.1, staging.example.com"></label>
          <label class="form-field full"><span class="form-label">Authorized private IP ranges (optional)</span>
            <input class="field" name="allow_cidrs" placeholder="127.0.0.1/32"></label>
          <div class="form-field full">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
              <span class="form-label">Test-account roles</span>
              <button class="button button-small" type="button" id="add-role-btn">＋ Add role</button>
            </div>
            <div id="role-rows">${roleRowHtml('anon', 0, '')}${roleRowHtml('alice', 1, 'Cookie')}</div>
          </div>
          <div class="form-field full"><button class="button button-primary" type="submit">Save profile to OS vault</button></div>
        </form></div></section>
      <section class="card"><div class="card-head"><div><h2 class="card-title">Approved authentication profiles</h2>
        <div class="card-note">${profiles.length} stored profile(s); raw credentials are never returned</div></div></div>
        <div class="card-body">${profiles.length ? profiles.map((p) => `<div class="identity-card" style="align-items:flex-start;flex-direction:column;gap:8px">
          <div style="display:flex;justify-content:space-between;width:100%;align-items:center">
            <div><div class="identity-name">${esc(p.name)}</div>
              <div class="identity-detail">Scope: ${esc((p.allow || []).join(', '))}${p.allow_cidrs?.length ? ` · CIDRs: ${esc(p.allow_cidrs.join(', '))}` : ''}</div></div>
            <div class="toolbar"><a class="button button-small" href="#new-assessment">Use</a>
              <button class="button button-small button-danger" data-delete-profile="${esc(p.id)}">Delete</button></div>
          </div>
          <div style="width:100%">${(p.sessions || []).map((r) => `<div class="mono" style="font-size:12px;margin-top:3px">${esc(r.name)} (level ${esc(r.level)}): ${r.has_credentials ? `${esc(r.header_name)} → ${esc(r.credential_ref)}` : 'anonymous (no credentials)'}</div>`).join('')}</div>
        </div>`).join('') : empty('No authentication profiles saved yet.')}</div></section>
    </div>
    ${scope ? `<div class="dashboard-grid equal" style="margin-top:14px"><section class="card"><div class="card-head"><div><h2 class="card-title">Active scan identities</h2>
      <div class="card-note">Credentials are masked and not returned to the dashboard</div></div></div>
      ${scope.identities.length ? scope.identities.map(identity => `<div class="identity-card"><div><div class="identity-name">${esc(identity.name)}</div>
        <div class="identity-detail">Privilege level ${esc(identity.level)} · ${identity.has_credentials ? 'credentials configured (hidden)' : 'no credentials'}</div></div>
        <span class="tag">${identity.level === 0 ? 'ANONYMOUS' : 'AUTHENTICATED'}</span></div>`).join('') : empty('No authentication sessions are configured in this assessment scope.')}</section>
      <section class="card"><div class="card-head"><div><h2 class="card-title">Authorization findings</h2>
        <div class="card-note">${checks.length} matching findings from selected scan</div></div></div>${findingRows(checks)}</section></div>` : ''}`;

  const bindRemove = () => {
    document.querySelectorAll('[data-remove-role]').forEach((btn) => {
      btn.onclick = () => {
        if (document.querySelectorAll('.role-row').length > 1) btn.closest('.role-row').remove();
      };
    });
  };
  bindRemove();
  $('#add-role-btn')?.addEventListener('click', () => {
    $('#role-rows').insertAdjacentHTML('beforeend', roleRowHtml('', 1, 'Cookie'));
    bindRemove();
  });
  $('#auth-profile-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const sessions = [...document.querySelectorAll('.role-row')].map((row) => ({
      name: row.querySelector('[data-role-name]').value.trim(),
      level: Number(row.querySelector('[data-role-level]').value),
      header_name: row.querySelector('[data-role-header]').value.trim(),
      secret: row.querySelector('[data-role-secret]').value || null
    }));
    const payload = {
      name: String(form.get('name') || '').trim(),
      allow: String(form.get('allow') || '').split(/[\s,]+/).filter(Boolean),
      allow_cidrs: String(form.get('allow_cidrs') || '').split(/[\s,]+/).filter(Boolean),
      sessions
    };
    try {
      await mutate('/api/auth-profiles', 'POST', payload);
      toast(`Profile '${payload.name}' saved to OS credential vault.`);
      renderAuthentication();
    } catch (error) { toast(error.message, true); }
  });
  document.querySelectorAll('[data-delete-profile]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!window.confirm('Delete this authentication profile and remove its vault credentials?')) return;
      try {
        await request(`/api/auth-profiles/${encodeURIComponent(btn.dataset.deleteProfile)}`, {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json', 'X-Kestrel-Action': 'confirm' }
        });
        toast('Authentication profile deleted.');
        renderAuthentication();
      } catch (error) { toast(error.message, true); }
    });
  });
  bindFindingRows();
}

async function renderReports() {
  const [reports, scans] = await Promise.all([get('/api/reports'), get('/api/scans')]);
  $('#page-content').innerHTML = `${pageHeading('Reports', 'Generate redacted HTML, PDF, JSON, CSV, or SARIF from stored assessment data.')}
    <section class="card"><div class="card-head"><div><h2 class="card-title">Generate a report</h2>
      <div class="card-note">Executive summary, target scope, findings, network observations, coverage, and limitations</div></div></div>
      <div class="card-body"><div class="toolbar"><select class="filter-select" id="report-scan">${scans.map(scan => `<option value="${esc(scan.id)}" ${scan.id===state.scanId?'selected':''}>${esc(scan.program)} · ${esc(scan.status)}</option>`).join('')}</select>
        <button class="button button-primary" id="report-pdf">Download PDF</button>
        <button class="button" id="report-html">Download HTML</button>
        <button class="button" id="report-json">Download JSON</button>
        <button class="button" id="report-csv">Download CSV</button>
        <button class="button" id="report-sarif">Download SARIF</button></div></div></section>
    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">Assessment report history</h2><div class="card-note">Reports are generated on demand from SQLite</div></div></div>
      ${reports.length ? `<div class="table-wrap"><table><thead><tr><th>Assessment</th><th>Status</th><th>Created</th><th>Exports</th></tr></thead><tbody>
      ${reports.map(row=>`<tr><td>${esc(row.program)}<div class="mono">${esc(row.scan_id)}</div></td><td>${statusBadge(row.status)}</td><td>${date(row.created)}</td>
      <td class="report-links">
        <button class="button button-small" data-report="${esc(row.scan_id)}" data-format="pdf">PDF</button>
        <button class="button button-small" data-report="${esc(row.scan_id)}" data-format="html">HTML</button>
        <button class="button button-small" data-report="${esc(row.scan_id)}" data-format="json">JSON</button>
        <button class="button button-small" data-report="${esc(row.scan_id)}" data-format="csv">CSV</button>
        <button class="button button-small" data-report="${esc(row.scan_id)}" data-format="sarif">SARIF</button>
      </td></tr>`).join('')}</tbody></table></div>` : empty('No reports are available until an assessment has been recorded.')}</section>`;
  const selectedReport = () => $('#report-scan')?.value || state.scanId;
  $('#report-pdf')?.addEventListener('click', () => downloadReport(selectedReport(), 'pdf', false));
  $('#report-html')?.addEventListener('click', () => downloadReport(selectedReport(), 'html', true));
  $('#report-json')?.addEventListener('click', () => downloadReport(selectedReport(), 'json', false));
  $('#report-csv')?.addEventListener('click', () => downloadReport(selectedReport(), 'csv', false));
  $('#report-sarif')?.addEventListener('click', () => downloadReport(selectedReport(), 'sarif', false));
  bindReportButtons();
}

function bindReportButtons() {
  document.querySelectorAll('[data-report][data-format]').forEach((button) => {
    button.addEventListener('click', () => downloadReport(
      button.dataset.report, button.dataset.format, button.dataset.format === 'html'
    ));
  });
}

async function downloadReport(scanId, format, open) {
  if (!scanId) { toast('Select an assessment first.', true); return; }
  try {
    const response = await request(
      `/api/reports/${encodeURIComponent(scanId)}?fmt=${encodeURIComponent(format)}`
    );
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    link.download = `${scanId}.${format}`;
    if (open) link.target = '_blank';
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
  } catch (error) { toast(error.message, true); }
}

async function renderSettings() {
  const data = await get('/api/system/dependencies');
  state.dependencies = data;
  $('#page-content').innerHTML = `${pageHeading('Settings & dependencies', 'Local runtime and external scanner availability. Kestrel never downloads binaries for you.')}
    <div class="metrics-grid">${metric('Python runtime', data.python, 'Current local interpreter')}
      ${metric('Kestrel', `v${data.kestrel}`, 'Installed package')}
      ${metric('SQLite', data.sqlite, 'Database engine')}
      ${metric('Available tools', `${data.tools.filter(x=>x.available).length}/${data.tools.length}`, 'Version and CLI compatibility checked')}</div>
    <section class="card"><div class="card-head"><div><h2 class="card-title">Scanner dependencies</h2><div class="card-note">Compatibility is checked before each assessment. Missing tools are reported and other adapters continue.</div></div>
      <button class="button button-small" id="reload-dependencies">Refresh</button></div>
      <div class="card-body"><div class="dependency-list">${data.tools.map(tool => `<div class="dependency-row">
        <span class="dependency-name">${esc(tool.name)}</span><span class="dependency-status ${esc(tool.status)}">${esc(tool.status.replace('_', ' '))}${tool.version ? ` · ${esc(tool.version)}` : ''}</span>
        <span class="dependency-path mono">${esc(tool.path || 'No compatible executable found')}</span>
        <div class="dependency-help">${esc(tool.message || `Recommended ${tool.recommended_version}`)}
          ${tool.release_url ? `<a href="${esc(tool.release_url)}" target="_blank" rel="noopener noreferrer">Official release</a>` : ''}
          ${tool.windows_install ? `<div class="mono">${esc(tool.windows_install)}</div>` : ''}</div></div>`).join('')}</div></div></section>
    <section class="card" style="margin-top:14px"><div class="card-head"><h2 class="card-title">Security configuration</h2></div>
      <div class="card-body"><div class="form-hint">TLS: certificate verification is enabled by default. For private PKI set KESTREL_CA_BUNDLE to a trusted PEM certificate.
      Dashboard: localhost-only. Set KESTREL_DASHBOARD_TOKEN to protect API routes with a local bearer token.
      Intrusive scanning: disabled unless KESTREL_INTRUSIVE=true is explicitly configured.</div></div></section>`;
  $('#reload-dependencies').addEventListener('click', renderSettings);
}

async function renderCliHelp() {
  const data = await get('/api/system/cli-help');
  $('#page-content').innerHTML = `${pageHeading('CLI help', 'Existing Typer CLI commands remain available from PowerShell or CMD.')}
    <section class="card"><div class="card-head"><div><h2 class="card-title">Commands</h2><div class="card-note">Run inside the installed Kestrel environment</div></div></div>
      <div class="card-body"><div class="dependency-list">${data.commands.map(command => `<div class="dependency-row">
        <span class="dependency-name">${esc(command.name)}</span><span class="dependency-path mono" style="grid-column:span 2">${esc(command.usage)}</span></div>`).join('')}</div>
      <div class="code-block" style="margin-top:14px">python -m kestrel --help
python -m kestrel scan --help
python -m kestrel report --fmt html
python -m kestrel report --fmt sarif
python -m kestrel serve --host 127.0.0.1</div></div></section>`;
}

async function renderDependencies() {
  const data = await get('/api/system/dependencies');
  state.dependencies = data;
  const availableCount = data.tools.filter((t) => t.available).length;
  $('#page-content').innerHTML = `${pageHeading('Dependency health', 'External integration availability, compatibility, and safety gating. Missing optional tools never affect Basic assessment reliability.')}
    <div class="metrics-grid">
      ${metric('Available integrations', `${availableCount}/${data.tools.length}`, 'Verified executables')}
      ${metric('Missing / incompatible', data.tools.length - availableCount, 'Recorded as coverage limitations only')}
      ${metric('Built-in engine', 'Ready', 'HTTP probe, headers, TLS, cookies, CORS, disclosure')}
      ${metric('Python / SQLite', `${data.python}`, `SQLite ${data.sqlite}`)}
    </div>
    <section class="card"><div class="card-head"><div><h2 class="card-title">External scanner integrations</h2>
      <div class="card-note">ProjectDiscovery HTTPX (major v1) is strictly distinguished from the Python HTTPX package CLI. Intrusive tools remain disabled unless explicitly authorized.</div></div>
      <button class="button button-small" id="reload-dep-health">Refresh checks</button></div>
      <div class="table-wrap"><table><thead><tr>
        <th>Tool</th><th>Installed</th><th>Compatible</th><th>Enabled</th><th>Version</th><th>Configured / Detected Path</th><th>Last Verified</th><th>Details</th>
      </tr></thead><tbody>${data.tools.map((t) => `<tr>
        <td><strong>${esc(t.name)}</strong><div class="mono">${esc(t.stage || 'optional')}</div></td>
        <td>${t.installed ? 'Yes' : 'No'}</td>
        <td><span class="status-badge ${esc(t.status)}">${esc(t.status.replace('_', ' '))}</span></td>
        <td>${t.enabled ? 'Enabled' : 'Disabled'}</td>
        <td>${esc(t.version || '—')}</td>
        <td class="mono">${esc(t.path || '—')}</td>
        <td>${date(t.checked_at)}</td>
        <td>${esc(t.message || `Compatible (${t.recommended_version})`)}</td>
      </tr>`).join('')}</tbody></table></div></section>`;
  $('#reload-dep-health')?.addEventListener('click', renderDependencies);
}

const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

async function renderResults() {
  if (!state.scanId) return renderNoScan('Assessment Results');
  const data = await get(`/api/scans/${encodeURIComponent(state.scanId)}/results`);
  const scan = data.scan;
  const info = data.target_info;
  const counts = data.counts;
  const sev = data.severity_summary;
  const secFindings = data.security_findings || [];
  const netServices = data.network_services || [];
  const logs = data.logs || [];

  const sevCards = [
    ['critical', 'Critical', sev.critical],
    ['high', 'High', sev.high],
    ['medium', 'Medium', sev.medium],
    ['low', 'Low', sev.low],
    ['info', 'Informational', sev.info],
    ['unverified', 'Unverified', sev.unverified]
  ];

  $('#page-content').innerHTML = `${pageHeading(
    `Assessment results · ${scan.program || scan.id}`,
    `Assessment ${scan.id} (${String(scan.assessment_mode || 'full').toUpperCase()} mode)`,
    `<div class="report-links">
      <button class="button button-primary button-small" data-report="${esc(scan.id)}" data-format="pdf">Download PDF</button>
      <button class="button button-small" data-report="${esc(scan.id)}" data-format="html">HTML</button>
      <button class="button button-small" data-report="${esc(scan.id)}" data-format="json">JSON</button>
      <button class="button button-small" data-report="${esc(scan.id)}" data-format="csv">CSV</button>
      <button class="button button-small" data-report="${esc(scan.id)}" data-format="sarif">SARIF</button>
    </div>`
  )}
    <section class="card"><div class="card-head"><div><h2 class="card-title">A. Executive summary</h2>
      <div class="card-note">Actual persisted assessment outcomes and coverage limitations</div></div>${statusBadge(scan.status)}</div>
      <div class="card-body">
        ${scan.error ? `<div class="dependency-error" style="margin-bottom:12px">${esc(scan.error)}</div>` : ''}
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-label">Target URL</div><div class="kv-val mono">${esc(info.submitted_url)}</div></div>
          <div class="kv-item"><div class="kv-label">Assessment ID</div><div class="kv-val mono">${esc(scan.id)}</div></div>
          <div class="kv-item"><div class="kv-label">Assessment Type</div><div class="kv-val">${esc(String(scan.assessment_mode || 'full').toUpperCase())} · ${scan.intrusive ? 'Intrusive' : 'Non-intrusive'}</div></div>
          <div class="kv-item"><div class="kv-label">Start / Completion</div><div class="kv-val">${date(scan.started || scan.created)} → ${scan.finished ? date(scan.finished) : 'In progress'}</div></div>
          <div class="kv-item"><div class="kv-label">Duration</div><div class="kv-val">${scan.duration_seconds == null ? '—' : `${Number(scan.duration_seconds).toFixed(1)}s`}</div></div>
          <div class="kv-item"><div class="kv-label">Security Findings</div><div class="kv-val">${counts.total} total (${counts.confirmed} confirmed · ${counts.configuration} config · ${counts.informational} info · ${counts.unverified} unverified)</div></div>
        </div>
        ${data.limitations?.length ? `<div class="form-hint" style="margin-top:12px"><strong>Important limitations:</strong> ${data.limitations.map(esc).join(' ')}</div>` : ''}
      </div></section>

    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">B. Severity summary</h2>
      <div class="card-note">Click any severity card to filter the security findings table (network ports excluded)</div></div>
      <button class="button button-small" id="clear-sev-filter">Show all</button></div>
      <div class="card-body">
        <div class="severity-cards">${sevCards.map(([key, label, val]) => `<button type="button" class="sev-card ${state.resultsSeverity === key ? 'active' : ''}" data-sev-filter="${key}">
          <div class="sev-card-label">${esc(label)}</div><div class="sev-card-count">${Number(val || 0)}</div></button>`).join('')}</div>
        ${severityChart(sev)}
      </div></section>

    <section class="card" style="margin-top:14px"><div class="card-head"><h2 class="card-title">C. Target information</h2></div>
      <div class="card-body"><div class="kv-grid">
        <div class="kv-item"><div class="kv-label">Submitted URL</div><div class="kv-val mono">${esc(info.submitted_url)}</div></div>
        <div class="kv-item"><div class="kv-label">Normalized URL</div><div class="kv-val mono">${esc(info.normalized_url)}</div></div>
        <div class="kv-item"><div class="kv-label">Authorized Scope</div><div class="kv-val mono">${esc(info.authorized_scope)}</div></div>
        <div class="kv-item"><div class="kv-label">HTTP Response Status</div><div class="kv-val">${esc(info.http_status)}</div></div>
        <div class="kv-item"><div class="kv-label">Protocol</div><div class="kv-val">${esc(info.protocol)}</div></div>
        <div class="kv-item"><div class="kv-label">TLS Certificate Status</div><div class="kv-val">${esc(info.tls_status)}</div></div>
        <div class="kv-item"><div class="kv-label">Response Time</div><div class="kv-val">${info.response_time_ms === 'Unavailable' ? 'Unavailable' : `${esc(info.response_time_ms)} ms`}</div></div>
        <div class="kv-item"><div class="kv-label">Server Information</div><div class="kv-val">${esc(info.server)}</div></div>
        <div class="kv-item"><div class="kv-label">Redirect Information</div><div class="kv-val">${esc(info.redirect_info)}</div></div>
      </div></div></section>

    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">D. Security findings</h2>
      <div class="card-note">Click any column header to sort, or click a row for full evidence and remediation</div></div>
      <input class="search-input" id="results-finding-search" placeholder="Search findings, evidence, category"></div>
      <div id="results-findings-table"></div></section>

    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">E. Network services</h2>
      <div class="card-note">Open port observations separated from vulnerability counts (${netServices.length} observed)</div></div></div>
      ${netServices.length ? `<div class="table-wrap"><table><thead><tr><th>Port</th><th>Protocol</th><th>Detected service</th><th>Status</th><th>Evidence</th></tr></thead><tbody>
        ${netServices.map((s) => `<tr><td class="mono">${esc(s.port)}</td><td>${esc(s.protocol)}</td><td>${esc(s.service)}</td><td>${esc(s.status)}</td><td>${esc(s.evidence)}</td></tr>`).join('')}
      </tbody></table></div>` : `<div class="card-body">${empty('No network service observations recorded.')}</div>`}</section>

    <section class="card" style="margin-top:14px"><div class="card-head"><h2 class="card-title">F. Assessment coverage</h2></div>
      <div class="table-wrap"><table><thead><tr><th>Capability</th><th>Status</th><th>Explanation</th></tr></thead><tbody>
        ${data.coverage.map((c) => `<tr><td><strong>${esc(c.capability)}</strong></td><td>${statusBadge(c.status.toLowerCase().replace(/ /g, '_'))}</td><td>${esc(c.reason)}</td></tr>`).join('')}
      </tbody></table></div>
      ${data.unavailable_tools?.length ? `<div class="card-body"><div class="form-hint"><strong>Missing / unavailable optional dependencies:</strong> ${data.unavailable_tools.map((t) => `${esc(t.name)} (${esc(t.reason)})`).join(' · ')}</div></div>` : ''}</section>

    <section class="card" style="margin-top:14px"><div class="card-head"><div><h2 class="card-title">Technical log viewer</h2>
      <div class="card-note">Sanitized execution events (${logs.length} entries)</div></div>
      <div class="toolbar">
        <button class="button button-small" id="toggle-logs">Expand / Collapse</button>
        <button class="button button-small" id="copy-logs">Copy logs</button>
        <button class="button button-small" id="download-logs">Download logs</button>
      </div></div>
      <div id="log-viewer-body" class="card-body">
        <div class="toolbar" style="margin-bottom:10px">
          <button class="button button-small" data-log-level="">ALL</button>
          <button class="button button-small" data-log-level="INFO">INFO</button>
          <button class="button button-small" data-log-level="WARNING">WARNING</button>
          <button class="button button-small" data-log-level="ERROR">ERROR</button>
          <input class="search-input" id="log-search" placeholder="Search logs">
        </div>
        <div class="log-viewer"><div class="log-list" id="log-list"></div></div>
      </div></section>`;

  const renderFindingsTable = () => {
    const q = ($('#results-finding-search')?.value || '').toLowerCase();
    let rows = secFindings.filter((f) => {
      if (state.resultsSeverity) {
        if (state.resultsSeverity === 'unverified') { if (f.classification !== 'unverified') return false; }
        else if (String(f.severity).toLowerCase() !== state.resultsSeverity) return false;
      }
      return `${f.title} ${f.source} ${f.classification} ${f.evidence}`.toLowerCase().includes(q);
    });
    const { key, dir } = state.resultsSort;
    rows = [...rows].sort((a, b) => {
      const av = key === 'severity' ? (SEV_RANK[a.severity] || 0) : (a[key] ?? '');
      const bv = key === 'severity' ? (SEV_RANK[b.severity] || 0) : (b[key] ?? '');
      const cmp = av < bv ? -1 : av > bv ? 1 : 0;
      return dir === 'asc' ? cmp : -cmp;
    });
    $('#results-findings-table').innerHTML = rows.length ? `<div class="table-wrap"><table class="table-clickable"><thead><tr>
      <th class="th-sort" data-sort="id">ID</th>
      <th class="th-sort" data-sort="title">Finding</th>
      <th class="th-sort" data-sort="severity">Severity</th>
      <th class="th-sort" data-sort="confidence">Confidence</th>
      <th class="th-sort" data-sort="classification">Category</th>
      <th class="th-sort" data-sort="status">Status</th>
      <th>Evidence</th>
    </tr></thead><tbody>${rows.map((f) => `<tr data-finding="${esc(f.id)}">
      <td class="mono">${esc(f.id)}</td>
      <td><strong>${esc(f.title)}</strong><div class="mono">${esc(f.source)}</div></td>
      <td>${severityBadge(f.severity)}</td>
      <td>${Math.round(Number(f.confidence || 0) * 100)}%</td>
      <td>${esc(f.classification)}</td>
      <td>${esc(f.status)}</td>
      <td class="mono">${esc(String(f.evidence || '—').slice(0, 80))}</td>
    </tr>`).join('')}</tbody></table></div>` : `<div class="card-body">${empty('No security findings match this filter.')}</div>`;
    document.querySelectorAll('[data-sort]').forEach((th) => {
      th.addEventListener('click', () => {
        const k = th.dataset.sort;
        state.resultsSort = { key: k, dir: state.resultsSort.key === k && state.resultsSort.dir === 'desc' ? 'asc' : 'desc' };
        renderFindingsTable();
      });
    });
    bindFindingRows();
  };

  let logLevel = '';
  const renderLogs = () => {
    const q = ($('#log-search')?.value || '').toLowerCase();
    const visible = logs.filter((l) => (!logLevel || l.level === logLevel) && `${l.stage} ${l.component} ${l.level} ${l.message}`.toLowerCase().includes(q));
    $('#log-list').innerHTML = visible.length ? visible.map((l) => `<div class="log-row">
      <span>${esc(l.timestamp)}</span><span>${esc(l.stage)}</span><span>${esc(l.component)}</span>
      <span class="log-level-${esc(l.level)}">${esc(l.level)}</span><span>${esc(l.message)}</span>
    </div>`).join('') : '<div style="padding:12px">No log entries match this filter.</div>';
  };

  renderFindingsTable();
  renderLogs();
  bindReportButtons();
  $('#results-finding-search')?.addEventListener('input', renderFindingsTable);
  $('#clear-sev-filter')?.addEventListener('click', () => { state.resultsSeverity = ''; renderResults(); });
  document.querySelectorAll('[data-sev-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.resultsSeverity = state.resultsSeverity === btn.dataset.sevFilter ? '' : btn.dataset.sevFilter;
      renderResults();
    });
  });
  document.querySelectorAll('[data-log-level]').forEach((btn) => {
    btn.addEventListener('click', () => { logLevel = btn.dataset.logLevel; renderLogs(); });
  });
  $('#log-search')?.addEventListener('input', renderLogs);
  $('#toggle-logs')?.addEventListener('click', () => {
    const body = $('#log-viewer-body');
    if (body) body.hidden = !body.hidden;
  });
  const formatLogsText = () => logs.map((l) => `[${l.timestamp}] [${l.level}] [${l.stage}/${l.component}] ${l.message}`).join('\n');
  $('#copy-logs')?.addEventListener('click', async () => {
    await navigator.clipboard?.writeText(formatLogsText());
    toast('Sanitized logs copied to clipboard.');
  });
  $('#download-logs')?.addEventListener('click', () => {
    const blob = new Blob([formatLogsText()], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${scan.id}-logs.txt`;
    document.body.append(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  });
}

async function renderPage() {
  const page = pageNames[state.page] ? state.page : 'overview';
  state.page = page;
  $('#page-title').textContent = pageNames[page];
  document.querySelectorAll('[data-page]').forEach(link => link.classList.toggle('active', link.dataset.page === page));
  $('#sidebar').classList.remove('open');
  try {
    const renderers = {
      overview: renderOverview, 'new-assessment': renderNewAssessment, results: renderResults,
      history: renderHistory, scope: renderScope, vulnerabilities: renderVulnerabilities,
      recon: renderRecon, authentication: renderAuthentication, reports: renderReports,
      dependencies: renderDependencies, settings: renderSettings, 'cli-help': renderCliHelp
    };
    await renderers[page]();
    if (page === 'history' && state.scanId) $('#cancel-live')?.addEventListener('click', cancelSelectedScan);
  } catch (error) {
    $('#page-content').innerHTML = `${pageHeading(pageNames[page], 'Kestrel could not load this view.')}
      <section class="card">${empty(error.message || 'An unexpected API error occurred.', '!')}</section>`;
    toast(error.message, true);
  }
}

async function watchScan(id) {
  if (!id || state.streamId === id) return;
  state.stream?.abort();
  state.streamId = id;
  const controller = new AbortController();
  state.stream = controller;
  let token = sessionStorage.getItem('kestrelApiToken');
  try {
    let response = await fetch(`/api/scans/${encodeURIComponent(id)}/events`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal: controller.signal
    });
    if (response.status === 401 && !token) {
      token = window.prompt('Enter the local Kestrel dashboard API token:');
      if (!token) return;
      sessionStorage.setItem('kestrelApiToken', token);
      response = await fetch(`/api/scans/${encodeURIComponent(id)}/events`, {
        headers: { Authorization: `Bearer ${token}` }, signal: controller.signal
      });
    }
    if (!response.ok || !response.body) throw new Error(`Live progress unavailable (${response.status})`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let split;
      while ((split = buffer.indexOf('\n\n')) >= 0) {
        const eventText = buffer.slice(0, split);
        buffer = buffer.slice(split + 2);
        const event = parseSse(eventText);
        if (event?.data) handleScanEvent(event);
      }
    }
  } catch (error) {
    if (error.name !== 'AbortError') console.warn('Kestrel live updates:', error.message);
  } finally {
    if (state.stream === controller) state.streamId = '';
    await loadScans().catch(() => {});
    if (state.page === 'history') await renderPage();
  }
}

function parseSse(text) {
  const event = { type: 'message', data: '' };
  for (const line of text.split('\n')) {
    if (line.startsWith('event:')) event.type = line.slice(6).trim();
    if (line.startsWith('data:')) event.data += line.slice(5).trim();
  }
  try { event.data = event.data ? JSON.parse(event.data) : null; } catch { event.data = null; }
  return event;
}

function handleScanEvent(event) {
  const data = event.data || {};
  if (event.type.startsWith('scan_')) {
    const terminal = ['completed', 'partially_completed', 'failed', 'cancelled', 'skipped', 'unavailable_dependency'];
    if (terminal.includes(data.status)) {
      toast(
        `Assessment ${data.status.replace('_', ' ')}. Open Assessment Results to inspect findings.`,
        ['failed', 'unavailable_dependency'].includes(data.status),
        data.error || ''
      );
    }
  }
  loadScans().then(() => {
    if (state.page === 'history' || state.page === 'overview' || state.page === 'results') renderPage();
  }).catch(() => {});
}

function changePage() {
  const raw = location.hash.slice(1) || 'overview';
  const [page, id] = raw.split('/');
  state.page = page || 'overview';
  if (id) {
    state.scanId = id;
    const sel = $('#active-scan');
    if (sel) sel.value = id;
  }
  renderPage();
}

window.addEventListener('hashchange', changePage);
$('#toast-clear-all')?.addEventListener('click', clearToasts);
$('#notif-history-btn')?.addEventListener('click', showNotificationHistory);
$('#active-scan').addEventListener('change', (event) => {
  state.scanId = event.target.value;
  watchScan(state.scanId);
  renderPage();
});
$('#refresh-button').addEventListener('click', async () => {
  try { await loadScans(); await renderPage(); toast('Local assessment data refreshed.'); }
  catch (error) { toast(error.message, true); }
});
$('#mobile-menu').addEventListener('click', () => $('#sidebar').classList.toggle('open'));

(async function boot() {
  try {
    await loadScans();
    await renderPage();
    const active = state.scans.find(scan => ['pending', 'running'].includes(scan.status));
    if (active) watchScan(active.id);
  } catch (error) {
    $('#page-content').innerHTML = `${pageHeading('Kestrel is unavailable', 'Unable to load local API data.')}
      <section class="card">${empty(error.message, '!')}</section>`;
  }
})();
