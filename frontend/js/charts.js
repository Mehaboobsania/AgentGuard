/**
 * Dependency-free SVG chart builders. Everything renders as crisp vectors
 * using only presentation attributes, so the strict CSP is never violated.
 */
import { escapeHtml, icon } from './ui.js';

export const COLORS = {
  ALLOW: '#34d399',
  DENY: '#f87171',
  REQUIRE_APPROVAL: '#fbbf24',
  LOW: '#5b9dff',
  MEDIUM: '#fbbf24',
  HIGH: '#fb923c',
  CRITICAL: '#f87171',
  accent: '#5b9dff',
  violet: '#a78bfa',
  cyan: '#22d3ee',
};

function niceMax(value) {
  if (value <= 4) return 4;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const steps = [1, 2, 2.5, 5, 10];
  for (const step of steps) {
    if (value <= step * magnitude) return step * magnitude;
  }
  return 10 * magnitude;
}

/**
 * Stacked bar chart for decisions over time.
 * data: [{ hour: '2026-01-01T13:00', ALLOW: n, DENY: n, REQUIRE_APPROVAL: n }]
 */
export function stackedBars(data = [], { height = 230 } = {}) {
  const width = 760;
  const pad = { left: 34, right: 10, top: 12, bottom: 28 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const rows = data.length ? data : [];
  const maxTotal = Math.max(1, ...rows.map((row) => (row.ALLOW || 0) + (row.DENY || 0) + (row.REQUIRE_APPROVAL || 0)));
  const max = niceMax(maxTotal);
  const slot = plotW / Math.max(rows.length, 1);
  const barW = Math.max(3, Math.min(18, slot * 0.62));

  const grid = [];
  for (let i = 0; i <= 4; i += 1) {
    const y = pad.top + plotH - (plotH * i) / 4;
    const value = Math.round((max * i) / 4);
    grid.push(`<line x1="${pad.left}" y1="${y}" x2="${width - pad.right}" y2="${y}" stroke="#1f3050" stroke-width="1" stroke-dasharray="${i === 0 ? '' : '3 4'}"/>`);
    grid.push(`<text x="${pad.left - 7}" y="${y + 4}" text-anchor="end" fill="#7184a8" font-size="10.5">${value}</text>`);
  }

  let bars = '';
  let labels = '';
  rows.forEach((row, index) => {
    const x = pad.left + slot * index + (slot - barW) / 2;
    const parts = [
      ['ALLOW', row.ALLOW || 0],
      ['REQUIRE_APPROVAL', row.REQUIRE_APPROVAL || 0],
      ['DENY', row.DENY || 0],
    ];
    let cursor = pad.top + plotH;
    const total = parts.reduce((sum, [, value]) => sum + value, 0);
    const tooltip = `${String(row.hour || '').slice(11, 16)}  ALLOW ${row.ALLOW || 0} / APPROVAL ${row.REQUIRE_APPROVAL || 0} / DENY ${row.DENY || 0}`;
    let segments = '';
    for (const [key, value] of parts) {
      if (!value) continue;
      const hgt = (value / max) * plotH;
      cursor -= hgt;
      segments += `<rect x="${x.toFixed(1)}" y="${cursor.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(0.8, hgt).toFixed(1)}" rx="1.5" fill="${COLORS[key]}"/>`;
    }
    bars += `<g><title>${escapeHtml(tooltip)}</title>${segments || `<rect x="${x.toFixed(1)}" y="${pad.top + plotH - 1}" width="${barW.toFixed(1)}" height="1" fill="#1f3050"/>`}</g>`;
    if (index % 4 === 0 || index === rows.length - 1) {
      const hour = String(row.hour || '').slice(11, 13);
      labels += `<text x="${(x + barW / 2).toFixed(1)}" y="${height - 8}" text-anchor="middle" fill="#7184a8" font-size="10.5">${escapeHtml(hour)}:00</text>`;
    }
    if (total === 0 && rows.length < 6) {
      // no-op
    }
  });

  return `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="Decisions per hour over the last 24 hours" preserveAspectRatio="xMidYMid meet">
    ${grid.join('')}${bars}${labels}
  </svg>`;
}

/**
 * Donut chart. segments: [{ label, value, color }]
 */
export function donut(segments = [], { size = 164, thickness = 18, centerLabel = 'total' } = {}) {
  const total = segments.reduce((sum, seg) => sum + (seg.value || 0), 0);
  const cx = size / 2;
  const cy = size / 2;
  const r = (size - thickness) / 2 - 2;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  let arcs = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#182848" stroke-width="${thickness}"/>`;
  if (total > 0) {
    for (const seg of segments) {
      const value = seg.value || 0;
      if (!value) continue;
      const length = (value / total) * circumference;
      arcs += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${seg.color}" stroke-width="${thickness}" stroke-dasharray="${length.toFixed(2)} ${(circumference - length).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 ${cx} ${cy})"><title>${escapeHtml(seg.label)}: ${value}</title></circle>`;
      offset += length;
    }
  }
  const display = total > 999 ? `${(total / 1000).toFixed(1)}k` : String(total);
  return `<svg class="chart" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="Risk distribution">
    ${arcs}
    <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="#e8eefc" font-size="24" font-weight="700">${escapeHtml(display)}</text>
    <text x="${cx}" y="${cy + 17}" text-anchor="middle" fill="#7184a8" font-size="11">${escapeHtml(centerLabel)}</text>
  </svg>`;
}

/** Horizontal bars: items [{ label, value, tone }] */
export function hbars(items = [], { tone = '' } = {}) {
  if (!items.length) return '';
  const max = Math.max(1, ...items.map((item) => item.value || 0));
  return items.map((item) => {
    const pct = Math.max(1.5, Math.round(((item.value || 0) / max) * 100));
    return `<div class="bar-row">
      <div class="bar-label" title="${escapeHtml(item.label)}">${escapeHtml(item.label)}</div>
      <div class="bar-track"><div class="bar-fill ${escapeHtml(item.tone || tone)}" data-bar-pct="${pct}"></div></div>
      <div class="bar-value">${Number(item.value || 0).toLocaleString()}</div>
    </div>`;
  }).join('');
}

/** Apply widths declared via data-bar-pct (CSSOM, CSP-safe). */
export function applyBarWidths(root = document) {
  root.querySelectorAll('[data-bar-pct]').forEach((el) => {
    const pct = Number(el.getAttribute('data-bar-pct'));
    if (Number.isFinite(pct)) el.style.width = `${Math.min(100, Math.max(0, pct))}%`;
  });
}

export function legend(items = []) {
  return `<div class="chart-legend">${items.map((item) => `<span class="legend-item"><span class="legend-swatch" data-swatch="${item.color}"></span>${escapeHtml(item.label)}</span>`).join('')}</div>`;
}

export function paintSwatches(root = document) {
  root.querySelectorAll('[data-swatch]').forEach((el) => {
    el.style.background = el.getAttribute('data-swatch');
  });
}

export function scoreRing(score = 0, level = 'LOW') {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const color = COLORS[String(level).toUpperCase()] || COLORS.accent;
  const r = 26;
  const c = 2 * Math.PI * r;
  const filled = (value / 100) * c;
  return `<div class="score-ring">
    <svg width="68" height="68" viewBox="0 0 68 68" role="img" aria-label="Risk score ${value} out of 100">
      <circle cx="34" cy="34" r="${r}" fill="none" stroke="#182848" stroke-width="7"/>
      <circle cx="34" cy="34" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${filled.toFixed(1)} ${(c - filled).toFixed(1)}" transform="rotate(-90 34 34)"/>
      <text x="34" y="38" text-anchor="middle" fill="#e8eefc" font-size="17" font-weight="700">${value}</text>
    </svg>
    <div><div class="small muted">Risk score</div><div class="strong">${escapeHtml(level || '--')}</div></div>
  </div>`;
}

export function miniMetric(iconName, label, value, tone = '') {
  return `<span class="badge ${tone}">${icon(iconName, 12)} ${escapeHtml(label)} ${escapeHtml(String(value))}</span>`;
}
