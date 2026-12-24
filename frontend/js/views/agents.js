/** Agent inventory: registered agents, lifecycle controls, kill switches, credentials and policies. */
import { api } from '../api.js';
import {
  badge, bindRefresh, confirmDialog, copyText, decisionBadge, escapeHtml, fmtDate, fmtTime, h, icon,
  loadingBlock, openModal, riskBadge, statusBadge, timeAgo, toast,
} from '../ui.js';
import { actionDetailHtml, errorBanner } from './shared.js';
import { refreshAgents, refreshTools, state, isAdmin } from '../store.js';

export async function render(root, ctx) {
  if (ctx.params.id) return renderDetail(root, ctx, ctx.params.id);
  return renderList(root, ctx);
}

function uniquePermissions(tools) {
  const map = new Map();
  for (const tool of tools || []) {
    const perm = tool.resource_action;
    if (!map.has(perm)) map.set(perm, []);
    map.get(perm).push(tool);
  }
  return map;
}

function permissionCheckboxes(tools, selected = []) {
  const map = uniquePermissions(tools);
  const selectedSet = new Set(selected);
  return [...map.entries()].map(([perm, list]) => `
    <label class="check-chip" title="${escapeHtml(list.map((t) => `${t.name}: ${t.description}`).join('\n'))}">
      <input type="checkbox" name="permissions" value="${escapeHtml(perm)}" ${selectedSet.has(perm) ? 'checked' : ''}>
      <span class="mono">${escapeHtml(perm)}</span>
    </label>`).join('');
}

function showKeyModal(title, apiKey, note) {
  const content = h('div', { class: 'stack' });
  const reveal = h('div', { class: 'key-reveal' });
  reveal.innerHTML = `<div class="small strong">${escapeHtml(title)}</div><code>${escapeHtml(apiKey)}</code>`;
  const copyBtn = h('button', { class: 'btn btn-primary', type: 'button' }, `${icon('copy', 15)} Copy API key`);
  copyBtn.innerHTML = `${icon('copy', 15)} Copy API key`;
  copyBtn.addEventListener('click', () => copyText(apiKey, 'API key copied'));
  const warning = h('div', { class: 'callout amber' }, note || 'Store this key now. Only its SHA-256 hash is stored by AgentGuard, so it cannot be shown again.');
  content.append(reveal, copyBtn, warning);
  openModal({ title, content, footer: [] });
}

/* ------------------------------------------------------------------ list */
async function renderList(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Agents</div><div class="page-desc">Autonomous agents registered with AgentGuard. Each agent authenticates with its own hashed API key, holds explicit permissions, and can be frozen individually or globally.</div></div>
      <div class="row-wrap">
        ${isAdmin() ? `<button class="btn btn-primary" data-action="create">${icon('plus', 15)} Register agent</button>` : ''}
        <button class="btn btn-ghost" data-action="refresh">${icon('refresh', 15)} Refresh</button>
      </div>
    </div>
    <div class="filters"><div class="field grow"><label class="label" for="agent-search">Search</label><input class="input" id="agent-search" placeholder="Filter by name, owner, status or permission..."></div></div>
    <div id="agents-body">${loadingBlock('Loading agents...')}</div>`;

  const body = root.querySelector('#agents-body');
  const search = root.querySelector('#agent-search');
  let agents = [];

  async function load() {
    try {
      agents = await refreshAgents();
      paint();
    } catch (err) {
      if (err.status !== 401) body.innerHTML = errorBanner(err.message);
    }
  }

  function paint() {
    const query = search.value.trim().toLowerCase();
    const filtered = agents.filter((agent) => {
      if (!query) return true;
      const haystack = [agent.name, agent.owner, agent.status, agent.risk_level, ...(agent.permissions || [])].join(' ').toLowerCase();
      return haystack.includes(query);
    });
    if (!filtered.length) {
      body.innerHTML = `<div class="panel">${agents.length ? '<div class="empty"><div class="empty-title">No agents match this filter</div></div>' : `<div class="empty"><div class="empty-title">No agents registered yet</div><div class="empty-desc">${isAdmin() ? 'Register your first agent to start enforcing policy.' : 'Ask an administrator to register an agent.'}</div></div>`}</div>`;
      return;
    }
    body.innerHTML = `<div class="grid grid-3">${filtered.map((agent) => {
      const stats = agent.stats || {};
      return `<div class="panel agent-card" data-agent-id="${escapeHtml(agent.id)}" role="link" tabindex="0">
        <div class="agent-head">
          <div class="agent-avatar">${icon('agents', 20)}</div>
          <div class="grow">
            <div class="row-between"><div class="agent-name">${escapeHtml(agent.name)}</div>${statusBadge(agent.status)}</div>
            <div class="agent-desc">${escapeHtml(agent.description || 'No description')}</div>
          </div>
        </div>
        <div class="row-wrap">
          ${riskBadge(agent.risk_level)}
          ${agent.kill_switch ? badge('KILL SWITCH ON', 'solid-red') : ''}
          ${agent.owner ? `<span class="small muted">${escapeHtml(agent.owner)}</span>` : ''}
        </div>
        <div class="agent-stats">
          <div class="stat-mini"><div class="v">${stats.requests ?? 0}</div><div class="l">Requests</div></div>
          <div class="stat-mini"><div class="v effect-ALLOW">${stats.executed ?? 0}</div><div class="l">Executed</div></div>
          <div class="stat-mini"><div class="v effect-DENY">${stats.blocked ?? 0}</div><div class="l">Blocked</div></div>
          <div class="stat-mini"><div class="v effect-REQUIRE_APPROVAL">${stats.approval_required ?? 0}</div><div class="l">Pending</div></div>
        </div>
        <div class="row-wrap">${(agent.permissions || []).slice(0, 6).map((p) => `<span class="chip neutral">${escapeHtml(p)}</span>`).join('')}${(agent.permissions || []).length > 6 ? `<span class="chip neutral">+${agent.permissions.length - 6}</span>` : ''}${!(agent.permissions || []).length ? '<span class="small muted">No permissions granted</span>' : ''}</div>
      </div>`;
    }).join('')}</div>`;
  }

  search.addEventListener('input', paint);

  root.addEventListener('click', (event) => {
    if (event.target.closest('[data-action="refresh"]')) { load(); return; }
    if (event.target.closest('[data-action="create"]')) { openCreateModal(ctx, load); return; }
    const card = event.target.closest('[data-agent-id]');
    if (card) ctx.navigate(`#/agents/${encodeURIComponent(card.dataset.agentId)}`);
  });
  root.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      const card = event.target.closest('[data-agent-id]');
      if (card) ctx.navigate(`#/agents/${encodeURIComponent(card.dataset.agentId)}`);
    }
  });

  await load();
  const stop = bindRefresh(root, load, undefined, 20000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}

async function openCreateModal(ctx, onDone) {
  try {
    if (!state.tools.length) await refreshTools();
  } catch (err) { toast(err.message, 'error'); return; }
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="form-grid">
      <div class="field"><label class="label" for="new-agent-name">Name</label><input class="input" id="new-agent-name" placeholder="e.g. BillingAssistant" maxlength="80"></div>
      <div class="field"><label class="label" for="new-agent-owner">Owner team</label><input class="input" id="new-agent-owner" placeholder="e.g. Finance" maxlength="120"></div>
      <div class="field span-2"><label class="label" for="new-agent-desc">Description</label><input class="input" id="new-agent-desc" placeholder="What is this agent responsible for?" maxlength="1000"></div>
      <div class="field"><label class="label" for="new-agent-risk">Risk level</label><select class="select" id="new-agent-risk"><option value="LOW">LOW</option><option value="MEDIUM" selected>MEDIUM</option><option value="HIGH">HIGH</option></select></div>
    </div>
    <div class="field"><span class="label">Permissions</span><div class="checkbox-row" id="new-agent-perms">${permissionCheckboxes(state.tools, [])}</div><span class="hint">A permission is necessary but not sufficient: the agent also needs an explicit ALLOW policy for each tool it calls.</span></div>`;
  const cancel = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Cancel');
  const submit = h('button', { class: 'btn btn-primary', type: 'button' }, 'Register agent');
  const modal = openModal({ title: 'Register agent', content, size: 'wide', footer: [cancel, submit] });

  submit.addEventListener('click', async () => {
    const name = content.querySelector('#new-agent-name').value.trim();
    if (name.length < 2) { toast('Agent name must be at least 2 characters', 'warning'); return; }
    const permissions = [...content.querySelectorAll('#new-agent-perms input:checked')].map((el) => el.value);
    submit.disabled = true;
    submit.innerHTML = '<span class="spinner"></span> Registering...';
    try {
      const created = await api('/agents', {
        method: 'POST',
        body: {
          name,
          owner: content.querySelector('#new-agent-owner').value.trim(),
          description: content.querySelector('#new-agent-desc').value.trim(),
          risk_level: content.querySelector('#new-agent-risk').value,
          permissions,
        },
      });
      modal.close();
      toast(`Agent '${created.name}' registered`, 'success');
      showKeyModal('Agent API key', created.api_key, created.note);
      await onDone();
    } catch (err) {
      toast(err.message, 'error');
      submit.disabled = false;
      submit.textContent = 'Register agent';
    }
  });
}

/* ---------------------------------------------------------------- detail */
async function renderDetail(root, ctx, agentId) {
  root.innerHTML = `<div class="loading-block"><span class="spinner lg"></span><span>Loading agent...</span></div>`;
  let agent;
  try {
    agent = await api(`/agents/${encodeURIComponent(agentId)}`);
  } catch (err) {
    root.innerHTML = `<a class="small" href="#/agents">&larr; Back to agents</a><div class="mt-2">${errorBanner(err.message)}</div>`;
    return;
  }

  function paint() {
    const stats = agent.stats || {};
    const admin = isAdmin();
    const credentials = agent.credentials || [];
    const activeCredentials = credentials.filter((c) => !c.revoked);
    root.innerHTML = `
      <div class="mb-2"><a class="small" href="#/agents">&larr; All agents</a></div>
      <div class="page-head">
        <div class="row">
          <div class="agent-avatar">${icon('agents', 22)}</div>
          <div>
            <div class="row-wrap"><div class="page-title">${escapeHtml(agent.name)}</div>${statusBadge(agent.status)}${riskBadge(agent.risk_level)}${agent.kill_switch ? badge('KILL SWITCH ON', 'solid-red') : ''}</div>
            <div class="page-desc">${escapeHtml(agent.description || 'No description')} ${agent.owner ? `&middot; Owner: ${escapeHtml(agent.owner)}` : ''}</div>
          </div>
        </div>
        <div class="row-wrap">
          ${admin ? `<button class="btn ${agent.kill_switch ? 'btn-success' : 'btn-danger'}" data-action="toggle-kill">${icon('zap', 15)} ${agent.kill_switch ? 'Release kill switch' : 'Engage kill switch'}</button>` : ''}
          ${admin ? `<button class="btn btn-ghost" data-action="edit">${icon('edit', 15)} Edit</button>` : ''}
          ${admin && agent.status !== 'ACTIVE' ? `<button class="btn btn-success" data-action="status" data-status="ACTIVE">${icon('check', 15)} Activate</button>` : ''}
          ${admin && agent.status === 'ACTIVE' ? `<button class="btn" data-action="status" data-status="DISABLED">Disable</button>` : ''}
          ${admin && agent.status !== 'REVOKED' ? `<button class="btn btn-danger" data-action="status" data-status="REVOKED">Revoke</button>` : ''}
        </div>
      </div>
      ${agent.kill_switch ? '<div class="banner red"><span class="effect-DENY">' + icon('ban', 22) + '</span><div class="grow"><div class="banner-title">Per-agent kill switch is active</div><div class="banner-text">Every request from this agent is denied at the policy stage, regardless of its policies.</div></div></div>' : ''}
      <div class="grid grid-kpi mb-2">
        <div class="panel kpi"><div class="kpi-top">Requests</div><div class="kpi-value">${stats.requests ?? 0}</div><div class="kpi-sub">All-time gateway submissions</div></div>
        <div class="panel kpi green"><div class="kpi-top">Allowed</div><div class="kpi-value">${stats.allowed ?? 0}</div><div class="kpi-sub">${stats.executed ?? 0} executed tools</div></div>
        <div class="panel kpi red"><div class="kpi-top">Blocked</div><div class="kpi-value">${stats.blocked ?? 0}</div><div class="kpi-sub">DENY verdicts</div></div>
        <div class="panel kpi amber"><div class="kpi-top">Pending approval</div><div class="kpi-value">${stats.approval_required ?? 0}</div><div class="kpi-sub">Waiting for a human</div></div>
        <div class="panel kpi violet"><div class="kpi-top">Active keys</div><div class="kpi-value">${stats.active_credentials ?? 0}</div><div class="kpi-sub">${credentials.length} issued in total</div></div>
        <div class="panel kpi cyan"><div class="kpi-top">Last seen</div><div class="kpi-value kpi-value-sm">${escapeHtml(agent.last_seen_at ? timeAgo(agent.last_seen_at) : 'Never')}</div><div class="kpi-sub">${escapeHtml(agent.last_seen_at ? fmtTime(agent.last_seen_at) : 'No authenticated calls yet')}</div></div>
      </div>
      <div class="grid grid-2 mb-2">
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('key', 16)} Permissions</span></div>
          <div class="panel-body">
            <div class="row-wrap">${(agent.permissions || []).map((p) => `<span class="chip">${escapeHtml(p)}</span>`).join('') || '<span class="muted small">No permissions granted. All tool calls fail closed.</span>'}</div>
            <div class="callout mt-3">Permissions only unlock evaluation. Each tool still needs an enabled ALLOW policy (or REQUIRE_APPROVAL) scoped to this agent or global.</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('shield', 16)} Identity</span></div>
          <div class="panel-body">
            <dl class="kv">
              <dt>Agent ID</dt><dd class="mono break">${escapeHtml(agent.id)}</dd>
              <dt>Owner</dt><dd>${escapeHtml(agent.owner || '--')}</dd>
              <dt>Registered</dt><dd>${escapeHtml(fmtDate(agent.created_at))}</dd>
              <dt>Updated</dt><dd>${escapeHtml(fmtTime(agent.updated_at))}</dd>
              <dt>Risk profile</dt><dd>${riskBadge(agent.risk_level)}</dd>
            </dl>
          </div>
        </div>
      </div>
      <div class="grid grid-2 mb-2">
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('key', 16)} API credentials</span>${admin ? `<button class="btn btn-sm btn-primary" data-action="issue-key">${icon('plus', 13)} Issue key</button>` : ''}</div>
          <div class="panel-body flush">${credentials.length ? `<div class="table-wrap"><table class="table compact">
            <thead><tr><th>Prefix</th><th>Label</th><th>Last used</th><th>Expires</th><th>Status</th>${admin ? '<th></th>' : ''}</tr></thead>
            <tbody>${credentials.map((cred) => {
              const expired = cred.expires_at && new Date(cred.expires_at + (String(cred.expires_at).endsWith('Z') ? '' : 'Z')) < new Date();
              return `<tr>
                <td><span class="chip neutral">${escapeHtml(cred.key_prefix)}&hellip;</span></td>
                <td class="small">${escapeHtml(cred.label || '--')}</td>
                <td class="small muted">${escapeHtml(cred.last_used_at ? timeAgo(cred.last_used_at) : 'Never')}</td>
                <td class="small muted">${escapeHtml(cred.expires_at ? fmtDate(cred.expires_at) : 'Never')}</td>
                <td>${cred.revoked ? badge('REVOKED', 'red') : expired ? badge('EXPIRED', 'amber') : badge('ACTIVE', 'green')}</td>
                ${admin ? `<td class="right">${cred.revoked ? '' : `<button class="btn btn-sm btn-danger" data-action="revoke-key" data-credential-id="${escapeHtml(cred.id)}" data-prefix="${escapeHtml(cred.key_prefix)}">Revoke</button>`}</td>` : ''}
              </tr>`;
            }).join('')}</tbody></table></div>` : `<div class="empty small">No credentials issued.</div>`}</div>
        </div>
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('sliders', 16)} Policies in scope (${(agent.policies || []).length})</span><a class="small" href="#/policies">Manage policies</a></div>
          <div class="panel-body flush">${(agent.policies || []).length ? `<div class="table-wrap"><table class="table compact">
            <thead><tr><th>Policy</th><th>Tool</th><th>Effect</th><th>Scope</th><th>On</th></tr></thead>
            <tbody>${agent.policies.map((p) => `<tr>
              <td class="small strong">${escapeHtml(p.name)}</td><td><span class="chip neutral">${escapeHtml(p.tool)}</span></td>
              <td><span class="effect-${escapeHtml(p.effect)} strong small">${escapeHtml(p.effect)}</span></td>
              <td><span class="chip neutral">${escapeHtml(p.scope)}</span></td>
              <td>${p.enabled ? badge('ON', 'green') : badge('OFF', 'neutral')}</td>
            </tr>`).join('')}</tbody></table></div>` : '<div class="empty small">No policies apply to this agent yet. Default-deny blocks every tool call.</div>'}</div>
        </div>
      </div>
      <div class="grid grid-2">
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('history', 16)} Recent actions</span></div>
          <div class="panel-body flush">${(agent.recent_actions || []).length ? `<div class="table-wrap"><table class="table compact">
            <thead><tr><th>Time</th><th>Tool</th><th>Decision</th><th>Status</th><th class="right">Risk</th></tr></thead>
            <tbody>${agent.recent_actions.map((a) => `<tr class="clickable" data-action-id="${escapeHtml(a.id)}">
              <td class="small muted nowrap">${escapeHtml(timeAgo(a.created_at))}</td>
              <td><span class="chip">${escapeHtml(a.tool)}</span></td>
              <td>${decisionBadge(a.decision)}</td><td>${statusBadge(a.status)}</td>
              <td class="right mono small">${escapeHtml(String(a.risk_score ?? 0))}</td>
            </tr>`).join('')}</tbody></table></div>` : '<div class="empty small">No actions from this agent yet.</div>'}</div>
        </div>
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('checkSquare', 16)} Approval history</span></div>
          <div class="panel-body flush">${(agent.approval_history || []).length ? `<div class="table-wrap"><table class="table compact">
            <thead><tr><th>Time</th><th>Tool</th><th>Status</th><th>Approver</th><th class="right">Risk</th></tr></thead>
            <tbody>${agent.approval_history.map((a) => `<tr>
              <td class="small muted nowrap">${escapeHtml(timeAgo(a.requested_at))}</td>
              <td><span class="chip">${escapeHtml(a.action)}</span></td>
              <td>${statusBadge(a.status)}</td><td class="small">${escapeHtml(a.approved_by || '--')}</td>
              <td class="right mono small">${escapeHtml(String(a.risk_score ?? 0))}</td>
            </tr>`).join('')}</tbody></table></div>` : '<div class="empty small">No approval requests from this agent.</div>'}</div>
        </div>
      </div>`;
  }

  async function reload() {
    try {
      agent = await api(`/agents/${encodeURIComponent(agentId)}`);
      paint();
    } catch (err) { toast(err.message, 'error'); }
  }

  root.addEventListener('click', async (event) => {
    const target = event.target.closest('[data-action]');
    if (target) {
      const action = target.dataset.action;
      if (action === 'toggle-kill') {
        const enable = !agent.kill_switch;
        const ok = await confirmDialog({
          title: enable ? 'Engage per-agent kill switch?' : 'Release per-agent kill switch?',
          message: enable ? `All requests from '${agent.name}' will be denied immediately until the switch is released.` : `Requests from '${agent.name}' will be evaluated against its policies again.`,
          confirmLabel: enable ? 'Engage kill switch' : 'Release',
          tone: enable ? 'danger' : 'primary',
        });
        if (!ok) return;
        try { await api(`/agents/${agent.id}`, { method: 'PATCH', body: { kill_switch: enable } }); toast(`Kill switch ${enable ? 'engaged' : 'released'}`, 'success'); await reload(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
      if (action === 'status') {
        const status = target.dataset.status;
        if (status === 'REVOKED') {
          const ok = await confirmDialog({ title: 'Revoke agent?', message: `Revoking '${agent.name}' permanently rejects all of its requests. Approve/deny pending items separately.`, confirmLabel: 'Revoke agent' });
          if (!ok) return;
        }
        try { await api(`/agents/${agent.id}`, { method: 'PATCH', body: { status } }); toast(`Agent status set to ${status}`, 'success'); await reload(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
      if (action === 'edit') { openEditModal(agent, reload); return; }
      if (action === 'issue-key') { openIssueKeyModal(agent, reload); return; }
      if (action === 'revoke-key') {
        const credId = target.dataset.credentialId;
        const ok = await confirmDialog({ title: 'Revoke API key?', message: `The key starting with '${target.dataset.prefix}' will stop working immediately. This cannot be undone.`, confirmLabel: 'Revoke key' });
        if (!ok) return;
        try { await api(`/agents/${agent.id}/credentials/${encodeURIComponent(credId)}/revoke`, { method: 'POST' }); toast('API key revoked', 'success'); await reload(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
    }
    const row = event.target.closest('[data-action-id]');
    if (row) {
      try {
        const detail = await api(`/actions/${encodeURIComponent(row.dataset.actionId)}`);
        openModal({ title: `Action ${detail.request_id || detail.id}`, content: actionDetailHtml(detail), size: 'wide' });
      } catch (err) { toast(err.message, 'error'); }
    }
  });

  paint();
  const stop = bindRefresh(root, reload, undefined, 15000);
  const observer = new MutationObserver(() => {
    if (!document.body.contains(root)) { stop(); observer.disconnect(); }
  });
  observer.observe(document.body, { childList: true });
}

async function openEditModal(agent, onDone) {
  try { if (!state.tools.length) await refreshTools(); } catch (err) { toast(err.message, 'error'); return; }
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="form-grid">
      <div class="field"><label class="label" for="edit-owner">Owner team</label><input class="input" id="edit-owner" value="${escapeHtml(agent.owner || '')}" maxlength="120"></div>
      <div class="field"><label class="label" for="edit-risk">Risk level</label><select class="select" id="edit-risk">${['LOW', 'MEDIUM', 'HIGH'].map((lvl) => `<option value="${lvl}" ${agent.risk_level === lvl ? 'selected' : ''}>${lvl}</option>`).join('')}</select></div>
      <div class="field span-2"><label class="label" for="edit-desc">Description</label><input class="input" id="edit-desc" value="${escapeHtml(agent.description || '')}" maxlength="1000"></div>
    </div>
    <div class="field"><span class="label">Permissions</span><div class="checkbox-row" id="edit-perms">${permissionCheckboxes(state.tools, agent.permissions || [])}</div></div>`;
  const cancel = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Cancel');
  const save = h('button', { class: 'btn btn-primary', type: 'button' }, 'Save changes');
  const modal = openModal({ title: `Edit ${agent.name}`, content, size: 'wide', footer: [cancel, save] });
  save.addEventListener('click', async () => {
    const permissions = [...content.querySelectorAll('#edit-perms input:checked')].map((el) => el.value);
    save.disabled = true;
    try {
      await api(`/agents/${agent.id}`, {
        method: 'PATCH',
        body: {
          owner: content.querySelector('#edit-owner').value.trim(),
          risk_level: content.querySelector('#edit-risk').value,
          description: content.querySelector('#edit-desc').value.trim(),
          permissions,
        },
      });
      modal.close();
      toast('Agent updated', 'success');
      await onDone();
    } catch (err) { toast(err.message, 'error'); save.disabled = false; }
  });
}

function openIssueKeyModal(agent, onDone) {
  const content = h('div', { class: 'stack' });
  content.innerHTML = `
    <div class="callout">A new API key will be generated. Only its hash is stored; the raw key is shown once.</div>
    <div class="form-grid">
      <div class="field"><label class="label" for="key-label">Label</label><input class="input" id="key-label" placeholder="e.g. ci-runner" maxlength="80"></div>
      <div class="field"><label class="label" for="key-expiry">Expires in (days, optional)</label><input class="input" id="key-expiry" type="number" min="1" max="3650" placeholder="Never"></div>
    </div>`;
  const cancel = h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => modal.close() }, 'Cancel');
  const issue = h('button', { class: 'btn btn-primary', type: 'button' }, 'Issue key');
  const modal = openModal({ title: `Issue API key for ${agent.name}`, content, footer: [cancel, issue] });
  issue.addEventListener('click', async () => {
    const label = content.querySelector('#key-label').value.trim();
    const expiryRaw = content.querySelector('#key-expiry').value.trim();
    const expires = expiryRaw ? Number(expiryRaw) : null;
    if (expires !== null && (!Number.isInteger(expires) || expires < 1 || expires > 3650)) { toast('Expiry must be between 1 and 3650 days', 'warning'); return; }
    issue.disabled = true;
    try {
      const created = await api(`/agents/${agent.id}/credentials`, { method: 'POST', body: { label, expires_in_days: expires } });
      modal.close();
      toast('API key issued', 'success');
      showKeyModal('New agent API key', created.api_key, created.note);
      await onDone();
    } catch (err) { toast(err.message, 'error'); issue.disabled = false; }
  });
}
