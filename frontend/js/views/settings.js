/** Settings: runtime controls, LLM provider configuration (keys encrypted at rest), rate limits and system info. */
import { api } from '../api.js';
import { badge, escapeHtml, fmtDate, icon, loadingBlock, toast } from '../ui.js';
import { errorBanner } from './shared.js';
import { isAdmin, refreshStatus, state } from '../store.js';

export async function render(root, ctx) {
  root.innerHTML = `
    <div class="page-head">
      <div><div class="page-title">Settings</div><div class="page-desc">Runtime gateway controls and optional LLM provider configuration. Policy enforcement, threat detection, risk scoring, approvals and auditing are deterministic and work with no model configured - LLM providers only improve natural-language planning and add advisory narratives.</div></div>
    </div>
    <div id="settings-body">${loadingBlock('Loading settings...')}</div>`;

  const bodyEl = root.querySelector('#settings-body');

  if (!isAdmin()) {
    try {
      const [status, llm] = await Promise.all([api('/system/status'), api('/llm/config')]);
      bodyEl.innerHTML = `
        <div class="banner amber">${icon('lock', 20)}<div class="grow"><div class="banner-title">Administrator access required to change settings</div><div class="banner-text">You are signed in as <strong>${escapeHtml(state.user?.name || '')}</strong> (${escapeHtml(state.user?.role || '')}). Runtime controls, LLM keys and integrations are visible to administrators only.</div></div></div>
        <div class="grid grid-2">
          <div class="panel"><div class="panel-head"><span class="panel-title">${icon('server', 16)} Platform</span></div><div class="panel-body"><dl class="kv">
            <dt>Version</dt><dd>${escapeHtml(status.version || '--')}</dd>
            <dt>Environment</dt><dd>${escapeHtml(status.environment || '--')}</dd>
            <dt>Global kill switch</dt><dd>${status.kill_switch_active ? badge('ACTIVE', 'red') : badge('OFF', 'green')}</dd>
            <dt>LLM provider setting</dt><dd><span class="chip neutral">${escapeHtml(llm.llm_provider || '--')}</span></dd>
            <dt>Configured providers</dt><dd>${(llm.configured_providers || []).map((p) => `<span class="chip">${escapeHtml(p)}</span>`).join(' ') || '<span class="muted">none - deterministic planner active</span>'}</dd>
            <dt>Featherless model</dt><dd class="mono small">${escapeHtml(llm.featherless_model || '--')}</dd>
            <dt>Audit chain</dt><dd>${status.audit_chain_verified ? badge('VERIFIED', 'green') : badge('BROKEN', 'red')}</dd>
          </dl></div></div>
          <div class="panel"><div class="panel-head"><span class="panel-title">${icon('shield', 16)} Deterministic guarantees</span></div><div class="panel-body stack gap-sm">
            <div class="callout green">Policy decisions, threat detection, risk scoring, approvals, kill switches and audit chaining never call a language model.</div>
            <div class="callout">Model output can only propose a tool call or add advisory text. Every proposed call is re-validated and re-evaluated by the gateway.</div>
            <div class="callout amber">A compromised or misbehaving model cannot bypass a DENY policy, a kill switch, or the human approval queue.</div>
          </div></div>
        </div>`;
    } catch (err) {
      bodyEl.innerHTML = errorBanner(err.message);
    }
    return;
  }

  let settings;
  try {
    settings = await api('/system/settings');
  } catch (err) {
    bodyEl.innerHTML = errorBanner(err.message);
    return;
  }

  function paint() {
    const llm = settings.llm || {};
    const models = settings.models || [];
    const limits = settings.rate_limits || {};
    bodyEl.innerHTML = `
      <div class="grid grid-2 mb-2">
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('sliders', 16)} Gateway runtime controls</span></div>
          <div class="panel-body stack">
            <div class="form-grid">
              <div class="field"><label class="label" for="set-ttl">Approval TTL (hours)</label><input class="input" id="set-ttl" type="number" min="1" max="720" value="${escapeHtml(String(settings.approval_ttl_hours))}"><span class="hint">Pending approvals expire after this window (1-720).</span></div>
              <div class="field"><label class="label" for="set-risk">Risk escalation threshold (50-101)</label><input class="input" id="set-risk" type="number" min="50" max="101" value="${escapeHtml(String(settings.risk_escalation_threshold))}"><span class="hint">Mutating ALLOW actions at or above this risk score (101 disables) require approval.</span></div>
              <div class="field"><label class="label" for="set-max">Max pending approvals per agent</label><input class="input" id="set-max" type="number" min="1" max="1000" value="${escapeHtml(String(settings.max_pending_approvals_per_agent))}"><span class="hint">Back-pressure limit on the approval queue per agent.</span></div>
              <div class="field"><label class="label">Global kill switch</label><div class="row mt-1">${settings.kill_switch_active ? badge('ACTIVE', 'red') : badge('OFF', 'green')}<span class="hint">Toggle from the top bar.</span></div></div>
            </div>
            <div class="row-wrap"><button class="btn btn-primary" id="set-save-runtime">${icon('check', 15)} Save runtime controls</button></div>
            <div class="callout">Changes apply to the next gateway request and are recorded in the audit chain.</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><span class="panel-title">${icon('server', 16)} Platform &amp; rate limits</span></div>
          <div class="panel-body">
            <dl class="kv mb-2">
              <dt>Version</dt><dd>${escapeHtml(settings.version || '--')}</dd>
              <dt>Environment</dt><dd>${escapeHtml(settings.environment || '--')}</dd>
              <dt>Operator session TTL</dt><dd>${escapeHtml(String(settings.session_ttl_hours))} hours</dd>
              <dt>Customer token TTL</dt><dd>${escapeHtml(String(settings.customer_token_ttl_hours))} hours</dd>
              <dt>Rate limiting</dt><dd>${limits.enabled ? badge('ENABLED', 'green') : badge('DISABLED', 'amber')}</dd>
            </dl>
            ${limits.enabled ? `<div class="table-wrap"><table class="table compact"><thead><tr><th>Bucket</th><th class="right">Requests / minute</th></tr></thead><tbody>
              <tr><td>Login attempts (per IP)</td><td class="right mono">${escapeHtml(String(limits.login_per_minute))}</td></tr>
              <tr><td>Customer chat (per IP)</td><td class="right mono">${escapeHtml(String(limits.chat_per_minute))}</td></tr>
              <tr><td>Gateway actions (per identity)</td><td class="right mono">${escapeHtml(String(limits.gateway_per_minute))}</td></tr>
              <tr><td>LLM / analysis endpoints</td><td class="right mono">${escapeHtml(String(limits.llm_per_minute))}</td></tr>
              <tr><td>Other write requests</td><td class="right mono">${escapeHtml(String(limits.writes_per_minute))}</td></tr>
            </tbody></table></div>` : ''}
          </div>
        </div>
      </div>
      <div class="panel mb-2">
        <div class="panel-head"><span class="panel-title">${icon('zap', 16)} LLM providers (optional)</span><div class="row-wrap">${llm.featherless_configured ? badge('Featherless configured', 'green') : badge('Featherless not configured', 'neutral')}${llm.anthropic_configured ? badge('Anthropic configured', 'green') : badge('Anthropic not configured', 'neutral')}</div></div>
        <div class="panel-body stack">
          <div class="callout">API keys are encrypted at rest with Fernet (key derived from <code>AGENTGUARD_SECRET</code>) and never returned by the API - only masked prefixes are shown. Leave a key field blank to keep the stored value.</div>
          <div class="form-grid">
            <div class="field"><label class="label" for="llm-provider">Planner provider</label><select class="select" id="llm-provider">
              ${['auto', 'featherless', 'anthropic', 'off', 'deterministic'].map((p) => `<option value="${p}" ${llm.provider_setting === p ? 'selected' : ''}>${p === 'off' || p === 'deterministic' ? 'off / deterministic' : p}</option>`).join('')}
            </select><span class="hint">auto tries Featherless, then Anthropic, then falls back to the deterministic rule planner.</span></div>
            <div class="field"><label class="label" for="llm-model">Featherless model</label><select class="select" id="llm-model">
              ${models.some((m) => m.id === llm.featherless_model) ? '' : `<option value="${escapeHtml(llm.featherless_model || '')}" selected>${escapeHtml(llm.featherless_model || '')} (current)</option>`}
              ${models.map((m) => `<option value="${escapeHtml(m.id)}" ${m.id === llm.featherless_model ? 'selected' : ''}>${escapeHtml(m.id)}${m.label ? ` - ${escapeHtml(m.label)}` : ''}</option>`).join('')}
            </select><span class="hint">Active: <span class="mono">${escapeHtml(llm.featherless_model || '--')}</span></span></div>
            <div class="field"><label class="label" for="llm-api-key">Featherless API key</label><input class="input" id="llm-api-key" type="password" autocomplete="off" placeholder="${escapeHtml(llm.featherless_api_key_masked || 'Not configured')}" maxlength="300"></div>
            <div class="field"><label class="label" for="llm-base-url">Featherless base URL</label><input class="input" id="llm-base-url" value="${escapeHtml(llm.featherless_base_url || '')}" maxlength="300" placeholder="https://api.featherless.ai/v1"></div>
            <div class="field"><label class="label" for="llm-anthropic-key">Anthropic API key</label><input class="input" id="llm-anthropic-key" type="password" autocomplete="off" placeholder="${llm.anthropic_configured ? 'Configured - leave blank to keep' : 'Not configured'}" maxlength="300"></div>
            <div class="field"><label class="label">Circuit breakers</label><div class="row-wrap mt-1">${(llm.circuits || []).map((c) => `<span class="chip ${c.state === 'open' ? 'red' : 'green'}">${escapeHtml(c.provider || c.name || 'provider')}: ${escapeHtml(c.state || 'closed')}</span>`).join('') || '<span class="muted small">No calls made yet</span>'}</div></div>
          </div>
          <div class="row-wrap">
            <button class="btn btn-primary" id="llm-save">${icon('check', 15)} Save LLM configuration</button>
            <button class="btn" id="llm-test">${icon('play', 15)} Test Featherless connection</button>
            <span class="small muted" id="llm-test-result"></span>
          </div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">${icon('lock', 16)} Security notes</span></div>
        <div class="panel-body stack gap-sm">
          <div class="callout">Default-deny: removing an ALLOW policy blocks the matching tool calls immediately. DENY always overrides ALLOW regardless of priority.</div>
          <div class="callout amber">The rate limiter is in-process per worker. Multi-instance deployments should add a shared limiter (Redis / API gateway / ingress) in front of AgentGuard.</div>
          <div class="callout green">Set <code>DOCS_ENABLED=false</code>, <code>AUTO_SEED=false</code>, a strong <code>AGENTGUARD_SECRET</code>, and explicit <code>CORS_ORIGINS</code> in production.</div>
        </div>
      </div>`;

    bodyEl.querySelector('#set-save-runtime').addEventListener('click', async (event) => {
      const btn = event.currentTarget;
      const payload = {
        approval_ttl_hours: Number(bodyEl.querySelector('#set-ttl').value),
        risk_escalation_threshold: Number(bodyEl.querySelector('#set-risk').value),
        max_pending_approvals_per_agent: Number(bodyEl.querySelector('#set-max').value),
      };
      if (!Number.isInteger(payload.approval_ttl_hours) || payload.approval_ttl_hours < 1 || payload.approval_ttl_hours > 720) { toast('Approval TTL must be between 1 and 720 hours', 'warning'); return; }
      if (!Number.isInteger(payload.risk_escalation_threshold) || payload.risk_escalation_threshold < 50 || payload.risk_escalation_threshold > 101) { toast('Risk threshold must be between 50 and 101', 'warning'); return; }
      if (!Number.isInteger(payload.max_pending_approvals_per_agent) || payload.max_pending_approvals_per_agent < 1 || payload.max_pending_approvals_per_agent > 1000) { toast('Max pending approvals must be between 1 and 1000', 'warning'); return; }
      btn.disabled = true;
      try {
        settings = await api('/system/settings', { method: 'PATCH', body: payload });
        toast('Runtime controls saved', 'success');
        paint();
      } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
    });

    bodyEl.querySelector('#llm-save').addEventListener('click', async (event) => {
      const btn = event.currentTarget;
      const body = {
        provider: bodyEl.querySelector('#llm-provider').value,
        model: bodyEl.querySelector('#llm-model').value,
        base_url: bodyEl.querySelector('#llm-base-url').value.trim(),
      };
      const key = bodyEl.querySelector('#llm-api-key').value.trim();
      const anthropicKey = bodyEl.querySelector('#llm-anthropic-key').value.trim();
      if (key) body.api_key = key;
      if (anthropicKey) body.anthropic_api_key = anthropicKey;
      btn.disabled = true;
      try {
        await api('/llm/config', { method: 'POST', body });
        toast('LLM configuration updated', 'success');
        settings = await api('/system/settings');
        paint();
      } catch (err) { toast(err.message, 'error'); btn.disabled = false; }
    });

    bodyEl.querySelector('#llm-test').addEventListener('click', async (event) => {
      const btn = event.currentTarget;
      const out = bodyEl.querySelector('#llm-test-result');
      const body = {};
      const key = bodyEl.querySelector('#llm-api-key').value.trim();
      const baseUrl = bodyEl.querySelector('#llm-base-url').value.trim();
      if (key) body.api_key = key;
      if (baseUrl) body.base_url = baseUrl;
      btn.disabled = true;
      out.textContent = 'Testing...';
      try {
        const res = await api('/llm/test', { method: 'POST', body });
        out.textContent = `${res.status}: ${res.message || ''}`;
        toast(res.status === 'connected' ? res.message : `Connection test: ${res.status} - ${res.message || ''}`, res.status === 'connected' ? 'success' : 'warning', 5000);
      } catch (err) { out.textContent = err.message; toast(err.message, 'error'); }
      finally { btn.disabled = false; }
    });
  }

  paint();
}
