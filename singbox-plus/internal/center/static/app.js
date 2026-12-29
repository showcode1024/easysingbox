'use strict';

const $ = id => document.getElementById(id);
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}[c]));

const state = {
  activity: null,
  activityFilter: { user_id: '', node_id: '', days: 7, q: '' },
  view: 'overview',
  session: null,
  users: [],
  nodes: [],
  subscriptions: [],
  overview: null,
  chart: null,
  logs: [],
  settings: { timezone_offset: 480, activity_retention_days: 30 },
  settingsLoaded: false,
  settingsDirty: false,
  activityRetentionDirty: false,
  templatesDirty: false,
  updateInfo: null,
  userMonth: '',
  userPeriod: null,
  trafficTask: null,
  trafficUser: null,
  subscriptionTask: null,
  syncFollowup: null,
  epoch: 0,
  refreshTask: null,
  requests: new Set(),
  toast: null,
};

const REFRESH_MS = 15000;
const REQUEST_TIMEOUT_MS = 15000;

const views = {
  overview: ['运行总览', '总览'],
  users: ['用户管理', '用户管理'],
  nodes: ['服务器', '服务器'],
  subscriptions: ['订阅', '订阅'],
  activity: ['行为分析', '行为分析'],
  logs: ['操作记录', '操作记录'],
  settings: ['设置', '设置'],
};

function bytes(value) {
  let n = Number(value || 0);
  if (!Number.isFinite(n)) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return (i ? n.toFixed(n >= 100 ? 1 : 2) : Math.round(n)) + ' ' + units[i];
}

function stamp(value) {
  if (!value) return '尚未上报';
  const shifted = Number(value) * 1000 + Number(state.settings.timezone_offset || 0) * 60000;
  return new Date(shifted).toISOString().slice(0, 19).replace('T', ' ');
}

function relative(value) {
  if (!value) return '尚未上报';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - Number(value)));
  if (s < 10) return '刚刚';
  if (s < 60) return s + ' 秒前';
  if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
  if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
  return Math.floor(s / 86400) + ' 天前';
}

function tzName() {
  const o = Number(state.settings.timezone_offset || 0);
  const mins = Math.abs(o) % 60;
  return 'UTC' + (o >= 0 ? '+' : '−') + Math.floor(Math.abs(o) / 60) + (mins ? ':' + String(mins).padStart(2, '0') : '');
}

function toast(message, error = false) {
  clearTimeout(state.toast);
  const host = $('modal').open ? $('modal') : document.body;
  const el = $('toast');
  host.appendChild(el);
  el.setAttribute('role', error ? 'alert' : 'status');
  el.textContent = message;
  el.className = error ? 'error' : '';
  el.hidden = false;
  state.toast = setTimeout(() => { el.hidden = true; }, 5000);
}

function cancelled() {
  const error = new Error('请求已取消');
  error.name = 'AbortError';
  return error;
}

function clearSyncFollowup() {
  if (state.syncFollowup) {
    clearTimeout(state.syncFollowup.timer);
    state.syncFollowup.controller?.abort();
    state.syncFollowup = null;
  }
}

function cancelRequests() {
  state.epoch++;
  clearSyncFollowup();
  for (const controller of state.requests) controller.abort();
  state.requests.clear();
  state.refreshTask = null;
}

async function api(path, method = 'GET', body, { signal, timeout = REQUEST_TIMEOUT_MS } = {}) {
  const epoch = state.epoch;
  const controller = new AbortController();
  const headers = {};
  let timedOut = false;

  const abort = () => controller.abort();
  if (signal?.aborted) throw cancelled();
  signal?.addEventListener('abort', abort, { once: true });
  state.requests.add(controller);
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeout);

  try {
    if (method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      if (state.session) headers['X-CSRF-Token'] = state.session.csrf;
    }
    const response = await fetch(path, {
      method,
      headers,
      body: method === 'GET' ? undefined : JSON.stringify(body || {}),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });
    let data;
    try {
      data = await response.json();
    } catch (error) {
      if (controller.signal.aborted) throw error;
      const type = response.headers.get('content-type') || '未知类型';
      throw new Error(`接口 ${path} 返回 HTTP ${response.status}（${type}），不是 JSON，请检查中控日志或反向代理。`);
    }
    if (epoch !== state.epoch || controller.signal.aborted) throw cancelled();
    if (!response.ok) {
      if (response.status === 401 && path !== '/api/auth/login') showLogin();
      throw new Error(data.error || '请求未完成');
    }
    return data;
  } catch (error) {
    if (epoch !== state.epoch) throw cancelled();
    if (timedOut) throw new Error('请求超时，请检查网络后重试。');
    if (controller.signal.aborted) throw cancelled();
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', abort);
    state.requests.delete(controller);
  }
}

function showLogin() {
  cancelRequests();
  Object.assign(state, {
    activity: null,
    activityFilter: { user_id: '', node_id: '', days: 7, q: '' },
    session: null,
    users: [],
    nodes: [],
    subscriptions: [],
    overview: null,
    chart: null,
    logs: [],
    settings: { timezone_offset: 480, activity_retention_days: 30 },
    settingsLoaded: false,
    settingsDirty: false,
    activityRetentionDirty: false,
    templatesDirty: false,
    updateInfo: null,
    userMonth: '',
    userPeriod: null,
  });
  $('app').hidden = true;
  $('loading').hidden = true;
  $('login').hidden = false;
  closeModal();
}

function showApp() {
  cancelRequests();
  $('login').hidden = true;
  $('loading').hidden = true;
  $('app').hidden = false;
  $('account').textContent = state.session.username;
  $('version').textContent = state.session.version;
  $('sidebar-origin').textContent = location.host;
  const selected = location.hash.slice(1);
  state.view = views[selected] ? selected : 'overview';
  setView(state.view, false);
}

function empty(title, description = '', action = '') {
  return `<div class="empty"><span class="empty-icon">◫</span><h3>${esc(title)}</h3>${description ? `<p>${esc(description)}</p>` : ''}${action}</div>`;
}

function badge(label, color = '') {
  return `<span class="badge ${color}">${esc(label)}</span>`;
}

function nodeBadge(node) {
  if (node.status === 'deleted') return badge('已归档', 'gray');
  if (node.status === 'detached') return badge('已解绑', 'gray');
  if (node.status === 'unjoined') return badge('等待接入', 'gray');
  if (node.last_error) return badge('运行/采集异常', 'red');
  if (!node.online) return badge('节点离线', 'gray');
  if (node.revision !== node.applied_revision) return badge('待同步', 'amber');
  return badge('已同步');
}

function userNodes(user) {
  if (!user.nodes.length) return '<span class="muted small">未分配</span>';
  return `<div class="node-tags">${user.nodes.map(n => `<span class="tag" title="${esc(n.name)}">${esc(n.name)}</span>`).join('')}</div>`;
}

function userStatus(user) {
  const pending = user.nodes.some(n => n.status === 'active' && n.revision !== n.applied_revision);
  const offline = user.nodes.some(n => n.status === 'active' && n.online === false);
  const base = user.enabled ? (user.quota_blocked ? badge('额度用尽', 'amber') : badge('已启用')) : badge('已禁用', 'gray');
  if (pending) return base + ' ' + badge('待节点确认', 'amber');
  if (offline) return base + ' ' + badge('节点离线', 'gray');
  return base;
}

function userRows(users, compact = false) {
  return users.map(user => `<tr>
    <td><div class="user-cell"><span class="avatar">${esc(user.name.slice(0, 1).toUpperCase())}</span><div><div class="cell-title">${esc(user.name)}</div><div class="cell-sub">${user.quota_bytes ? `${bytes(user.quota_used)} / ${bytes(user.quota_bytes)} · ${user.quota_period === 'monthly' ? '本月' : '累计'}` : esc(user.id.slice(0, 14)) + '…'}</div></div></div></td>
    <td>${userNodes(user)}</td>
    <td>${userStatus(user)}</td>
    <td class="traffic-number traffic-up" data-label="↑ 上传">${bytes(compact ? user.up : user.period_up)}</td>
    <td class="traffic-number traffic-down" data-label="↓ 下载">${bytes(compact ? user.down : user.period_down)}</td>
    <td class="traffic-number" data-label="合计"><strong>${bytes(compact ? user.total : user.period_total)}</strong></td>
    <td><div class="table-actions">
      <button data-action="activity-user" data-id="${user.id}">分析</button>
      <button data-action="traffic" data-id="${user.id}">流量</button>
      <button data-action="subscription" data-id="${user.id}">订阅</button>
      ${compact ? '' : `
      <button data-action="quota-user" data-id="${user.id}">额度</button>
      <button data-action="edit-user" data-id="${user.id}">编辑</button>
      <button data-action="toggle-user" data-id="${user.id}">${user.enabled ? '禁用' : '启用'}</button>
      <button data-action="delete-user" data-id="${user.id}" class="red">删除</button>`}
    </div></td>
  </tr>`).join('');
}

function trafficDirections(value) {
  return `<div class="metric-directions"><span class="traffic-up">↑ 上传<strong>${bytes(value.up)}</strong></span><span class="traffic-down">↓ 下载<strong>${bytes(value.down)}</strong></span></div>`;
}

function renderOverview() {
  const o = state.overview;
  if (!o) {
    $('content').innerHTML = empty('正在读取数据…');
    return;
  }
  const activeUsers = state.users.filter(u => !u.deleted).sort((a, b) => b.total - a.total).slice(0, 5);
  $('content').innerHTML = `
    <div class="cards">
      <div class="card metric-primary"><div class="metric-title">累计用户流量<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 16 11 10l4 4 5-8M15 6h5v5M4 4v16h16"/></svg></span></div><div class="metric-value">${bytes(o.lifetime.total)}</div>${trafficDirections(o.lifetime)}</div>
      <div class="card"><div class="metric-title">今日流量<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/></svg></span></div><div class="metric-value">${bytes(o.today.total)}</div>${trafficDirections(o.today)}</div>
      <div class="card"><div class="metric-title">在线服务器<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="17" height="7" rx="2"/><rect x="3.5" y="13.5" width="17" height="7" rx="2"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></svg></span></div><div class="metric-value">${o.online_nodes}<small>/ ${o.nodes} 台</small></div>${o.pending_nodes ? `<div class="metric-note">${o.pending_nodes} 台待接入</div>` : ''}</div>
      <div class="card"><div class="metric-title">代理用户<span class="metric-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3.25"/><path d="M3 20v-2a6 6 0 0 1 12 0v2M16 5a3.25 3.25 0 0 1 0 6.5M17.5 14a5 5 0 0 1 3.5 4.75V20"/></svg></span></div><div class="metric-value">${o.users}<small>位</small></div><div class="metric-note"><strong>${o.enabled_users} 位启用</strong>${o.quota_blocked_users ? ` · ${o.quota_blocked_users} 位额度用尽` : ''} · ${o.users - o.enabled_users - (o.quota_blocked_users || 0)} 位禁用</div></div>
    </div>
    <div class="section-grid">
      <section class="card"><div class="card-head"><div><h3>近 7 天流量</h3></div></div><div id="overview-chart"></div></section>
      <section class="card"><div class="card-head"><div><h3>运行状态</h3></div></div>
        <div class="mini-stat"><span class="status-row"><i class="status-dot"></i>在线服务器</span><strong>${o.online_nodes}<small class="muted small"> / ${o.nodes}</small></strong></div>
        <div class="mini-stat"><span class="status-row"><i class="status-dot amber"></i>配置待生效</span><strong>${o.unsynced_nodes}</strong></div>
        <div class="mini-stat"><span class="status-row"><i class="status-dot red"></i>应用或采集异常</span><strong>${o.error_nodes}</strong></div>
        <div class="mini-stat monthly-stat"><div class="monthly-summary"><span class="muted">本月累计</span><strong>${bytes(o.month.total)}</strong></div>${trafficDirections(o.month)}</div>
      </section>
    </div>
    <div class="section-header"><h3>用户流量排行</h3><button class="text-button" data-view="users">查看全部 →</button></div>
    <section class="card table-card">${activeUsers.length ? `<div class="table-scroll"><table class="users-table"><thead><tr><th>用户</th><th>授权服务器</th><th>状态</th><th>累计上传</th><th>累计下载</th><th>合计</th><th>操作</th></tr></thead><tbody>${userRows(activeUsers, true)}</tbody></table></div>` : empty('还没有用户', '', '<button class="primary" data-action="new-node">接入服务器</button>')}</section>`;
  drawChart('overview-chart', state.chart?.daily || [], true);
}

function drawChart(target, rows, split = false) {
  const el = $(target);
  if (!el) return;
  el.chartRows = rows;
  el.chartSplit = split;
  const width = Math.max(240, el.clientWidth || 640);
  const height = width < 400 ? 170 : 180;
  const left = width < 400 ? 52 : 60;
  const right = 12;
  const top = 18;
  const bottom = 20;
  const series = split
    ? [{ key: 'up', label: '上传', color: 'var(--upload)' }, { key: 'down', label: '下载', color: 'var(--download)' }]
    : [{ key: 'total', label: '合计', color: 'var(--accent)' }];
  const peak = Math.max(0, ...series.flatMap(item => rows.map(row => Number(row[item.key]) || 0)));
  const max = Math.max(1, peak);
  const total = rows.reduce((sum, row) => sum + (Number(row.total) || 0), 0);
  const baseline = height - bottom;
  const plotHeight = baseline - top;
  const grid = [0, 0.25, 0.5, 0.75, 1].map(fraction => {
    const y = baseline - fraction * plotHeight;
    return `<line x1="${left}" x2="${width - right}" y1="${y}" y2="${y}" stroke="var(--line)" stroke-dasharray="3 5"/><text x="${left - 10}" y="${y + 3}" text-anchor="end" fill="var(--muted)" font-size="10">${bytes(fraction * peak)}</text>`;
  }).join('');
  const plots = series.map(item => {
    const points = rows.map((row, index) => [
      left + index * (width - left - right) / Math.max(1, rows.length - 1),
      baseline - (Number(row[item.key]) || 0) / max * plotHeight,
    ]);
    const line = points.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join(' ');
    const area = points.length ? `${line} L${points.at(-1)[0]},${baseline} L${points[0][0]},${baseline} Z` : '';
    const markers = points.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="${i === points.length - 1 ? 3.5 : 2}" fill="var(--panel)" stroke="${item.color}" stroke-width="1.7"><title>${esc(rows[i].date)} · ${item.label} ${bytes(rows[i][item.key])}</title></circle>`).join('');
    return `<defs><linearGradient id="${target}-${item.key}-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${item.color}" stop-opacity="0.1"/><stop offset="100%" stop-color="${item.color}" stop-opacity="0.01"/></linearGradient></defs><path d="${area}" fill="url(#${target}-${item.key}-fill)"/><path d="${line}" fill="none" stroke="${item.color}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>${markers}`;
  }).join('');
  const summaryRight = split
    ? `<div class="traffic-legend"><span><i></i>上传 ${bytes(rows.reduce((s, r) => s + (Number(r.up) || 0), 0))}</span><span class="download"><i></i>下载 ${bytes(rows.reduce((s, r) => s + (Number(r.down) || 0), 0))}</span></div>`
    : `<span>本期合计 · 日均 ${bytes(total / Math.max(1, rows.length))}</span>`;
  el.innerHTML = `
    <div class="chart-summary"><strong>${bytes(total)}</strong>${summaryRight}</div>
    <svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(rows.length + ' 天' + (split ? '上传与下载' : '流量') + '趋势，合计 ' + bytes(total))}">${grid}${plots}</svg>
    <div class="chart-labels"><span>${esc(rows[0]?.date || '—')}</span><span>${peak ? (split ? '单向峰值 ' : '峰值 ') + bytes(peak) : '暂无上报流量'}</span><span>${esc(rows.at(-1)?.date || '—')}</span></div>`;
}

function monthLabel(value) {
  if (!/^\d{4}-\d{2}$/.test(value || '')) return '本月';
  const [year, month] = value.split('-');
  return `${year} 年 ${Number(month)} 月`;
}

function monthOptions(period) {
  return (period?.months || []).map(month => `<option value="${esc(month)}" ${month === period.month ? 'selected' : ''}>${monthLabel(month)}${month === period.latest_month ? ' · 本月' : ''}</option>`).join('');
}

function periodNote(period) {
  return period?.partial ? '<p class="period-caption">此月部分明细已超过 180 天保留期，合计可能不完整。</p>' : '';
}

function renderUsers() {
  const query = $('search').value.toLowerCase();
  const users = state.users.filter(user => !user.deleted && (!query || user.name.toLowerCase().includes(query) || user.nodes.some(node => node.name.toLowerCase().includes(query))));
  const period = state.userPeriod;
  $('user-month').innerHTML = monthOptions(period);
  $('user-month').disabled = !period;
  $('content').innerHTML = `<section class="card table-card">
    <div class="table-heading"><div><h3>${monthLabel(period?.month)} · 用户流量</h3></div><span>${users.length} 位用户</span></div>
    ${users.length ? `<div class="table-scroll"><table class="users-table"><thead><tr><th>用户</th><th>授权服务器</th><th>状态</th><th>↑ 上传</th><th>↓ 下载</th><th>合计</th><th>操作</th></tr></thead><tbody>${userRows(users)}</tbody></table></div>` : empty(query ? '没有匹配的用户' : '还没有用户', '', '<button class="primary" data-action="new-user">新增用户</button>')}
  </section>${periodNote(period)}`;
}

function serverActions(n) {
  const button = (action, label, danger = false) => `<button class="${danger ? 'danger' : ''}" data-action="${action}" data-id="${esc(n.id)}">${label}</button>`;
  const buttons = [button('node-detail', '详情')];
  if (n.status === 'deleted') return buttons.join('') + button('restore-node', '恢复为未绑定');
  if (n.status === 'active') buttons.unshift(button('node-users', '授权用户'));
  buttons.unshift(button('join-code', n.status === 'active' ? '重连接入码' : n.status === 'detached' ? '重绑此服务器' : '生成接入码'));
  buttons.push(button('rename-node', '改名'));
  if (n.registered) buttons.push(button('revoke-node', '解绑', true));
  return buttons.join('') + button('delete-node', '归档', true);
}

function renderNodes() {
  const q = $('search').value.toLowerCase();
  const nodes = state.nodes.filter(n => !q || n.name.toLowerCase().includes(q) || n.hostname.toLowerCase().includes(q));
  const card = n => `<section class="card node-card">
    <div class="card-head"><div><div class="node-name">${esc(n.name)}</div><div class="node-id">${esc(n.hostname || n.id.slice(0, 18) + '…')}</div></div>${nodeBadge(n)}</div>
    <div class="node-metrics"><div><span>累计用户流量</span><strong>${bytes(n.total)}</strong></div><div><span>已分配用户</span><strong>${n.users_count} 位</strong></div></div>
    <div class="node-line"><span>最后同步</span><b title="${stamp(n.last_seen)}">${n.online ? relative(n.last_seen) : stamp(n.last_seen)}</b></div>
    <div class="node-line"><span>已生效 / 目标</span><b>${n.applied_revision} / ${n.revision}</b></div>
    <div class="node-line"><span>代理服务</span><b>${!n.last_seen ? '尚未确认' : (n.online ? '' : '上次上报 · ') + (n.service_running ? '运行中' : '已停止')}</b></div>
    ${!n.online && n.registered ? '<p class="form-help">离线期间的授权和额度变更等待节点上线。</p>' : ''}
    ${n.last_error ? `<div class="node-error">${esc(n.last_error)}</div>` : ''}
    <div class="node-buttons">${serverActions(n)}</div>
  </section>`;
  const live = nodes.filter(n => n.status !== 'deleted');
  const archived = nodes.filter(n => n.status === 'deleted');
  $('content').innerHTML = `<div class="node-grid">${live.map(card).join('') || empty('暂无匹配的服务器', '', '<button class="primary" data-action="new-node">添加服务器</button>')}</div>`
    + (archived.length ? `<details><summary>归档服务器与历史流量（${archived.length}）</summary><div class="node-grid">${archived.map(card).join('')}</div></details>` : '');
}

function subscriptionStatus(data) {
  if (data.subscription_enabled === false) return badge('已失效', 'gray');
  if (data.subscription_expired) return badge('已过期', 'amber');
  if (!data.enabled) return badge('用户已禁用', 'gray');
  if (data.quota_blocked) return badge('额度用尽', 'amber');
  return badge('有效');
}

function filteredSubscriptions() {
  const query = $('search').value.toLowerCase();
  return state.subscriptions.filter(item => !query || (item.name + ' ' + (item.subscription_name || 'plzquick')).toLowerCase().includes(query));
}

function subscriptionRows(rows = filteredSubscriptions()) {
  if (!rows.length) return empty($('search').value ? '没有匹配的订阅' : '还没有用户订阅');
  return `<div class="table-scroll"><table class="subscriptions-table"><thead><tr><th>用户</th><th>订阅名称</th><th>节点</th><th>过期时间（${tzName()}）</th><th>状态</th><th>操作</th></tr></thead><tbody>${rows.map(item => `<tr><td class="cell-title">${esc(item.name)}</td><td data-label="订阅">${esc(item.subscription_name || 'plzquick')}</td><td data-label="节点">${item.nodes_count}</td><td data-label="过期时间">${item.subscription_expires_at ? stamp(item.subscription_expires_at) : '永不过期'}</td><td>${subscriptionStatus(item)}</td><td><div class="table-actions"><button data-action="subscription" data-id="${esc(item.id)}">链接与设置</button></div></td></tr>`).join('')}</tbody></table></div>`;
}

function renderSubscriptions(listOnly = false) {
  const rows = filteredSubscriptions();
  if (listOnly) {
    $('subscription-list').innerHTML = subscriptionRows(rows);
    $('subscription-count').textContent = rows.length + ' 个';
    return;
  }
  $('content').innerHTML = `
    <section class="card table-card"><div class="table-heading"><h3>用户订阅</h3><span id="subscription-count">${rows.length} 个</span></div><div id="subscription-list">${subscriptionRows(rows)}</div></section>
    <details class="card subscription-templates"><summary>订阅模板</summary>
      <form id="subscription-template-form" class="form-grid">
        <label>节点名称模板<input name="node_name_template" value="${esc(state.settings.node_name_template || '{{server}} · {{inbound}}')}" maxlength="160" required></label>
        <p class="form-help">{{server}} 服务器 · {{inbound}} 入口 · {{username}} 用户 · {{index}} 序号</p>
        <label>Clash / Mihomo 模板<textarea name="clash_template" rows="12" required spellcheck="false">${esc(state.settings.clash_template || '')}</textarea></label>
        <p class="form-help">{{proxies}} 节点列表 · {{proxy_names_yaml}} 节点名称(YAML) · {{proxy_names}} 节点名称(JSON) · {{subscription_name}} 订阅名称 · {{group_name}} 策略组名 · {{proxy_groups}} 策略组 · {{rules}} 规则</p>
        <div class="form-footer"><button type="button" data-action="reset-templates">恢复默认模板</button><button type="submit" class="primary">保存模板</button></div>
      </form>
    </details>`;
}

function activityPath() {
  return 'activity?' + Object.entries(state.activityFilter).map(([key, value]) => encodeURIComponent(key) + '=' + encodeURIComponent(value)).join('&');
}

function activityBars(data) {
  const rows = data.daily || [];
  const max = Math.max(1, ...rows.map(r => Number(r.count) || 0));
  const bars = rows.map(row => {
    const count = Number(row.count) || 0;
    const h = Math.max(count ? 2 : 0, count / max * 100);
    return `<div class="activity-bar" title="${esc(row.date)} · ${count} 次"><svg viewBox="0 0 10 100" preserveAspectRatio="none" aria-hidden="true"><rect x="0" y="${100 - h}" width="10" height="${h}" rx="1" fill="#568ded"/></svg></div>`;
  }).join('');
  return `<div class="activity-bars" aria-label="每日域名访问次数">${bars}</div><div class="activity-chart-axis"><span>${esc(rows[0]?.date || '—')}</span><span>${esc(rows.at(-1)?.date || '—')}</span></div>`;
}

function renderActivity(bodyOnly = false) {
  const data = state.activity;
  const filter = state.activityFilter;
  const options = (rows, selected) => rows.map(row => `<option value="${esc(row.id)}" ${row.id === selected ? 'selected' : ''}>${esc(row.name)}</option>`).join('');
  if (!bodyOnly) {
    $('content').innerHTML = `
      <form id="activity-filter-form" class="activity-filters">
        <label>用户<select name="user_id"><option value="">全部用户</option>${options(data?.users || state.users, filter.user_id)}</select></label>
        <label>服务器<select name="node_id"><option value="">全部服务器</option>${options(data?.nodes || state.nodes, filter.node_id)}</select></label>
        <label>时间<select name="days"></select></label>
        <label class="activity-search">域名<input name="q" value="${esc(filter.q)}" maxlength="100" placeholder="按域名子串过滤"></label>
        <button type="submit" class="primary">查询</button>
      </form>
      <div id="activity-body"></div>`;
  }
  const days = $('activity-filter-form')?.elements.namedItem('days');
  const retention = Number(data?.retention_days ?? state.settings.activity_retention_days);
  if (days && days.dataset.retention !== String(retention)) {
    const selected = Math.min(Number(days.value || filter.days), retention);
    const ranges = [1, 7, 30, 60, 90].filter(n => n < retention);
    ranges.push(retention);
    if (!ranges.includes(selected)) ranges.push(selected);
    days.replaceChildren(...ranges.sort((a, b) => a - b).map(n => new Option(`近 ${n} 天`, n, false, n === selected)));
    days.dataset.retention = String(retention);
  }
  if (!data) {
    $('activity-body').innerHTML = empty('正在读取行为记录…');
    return;
  }
  for (const [name, rows] of [['user_id', data.users], ['node_id', data.nodes]]) {
    const select = $('activity-filter-form')?.elements.namedItem(name);
    if (select && select.options?.length === 1) select.insertAdjacentHTML('beforeend', options(rows, filter[name]));
  }
  const s = data.summary || {};
  const ranking = (title, rows) => `<section class="card activity-ranking"><div class="card-head"><h3>${title}</h3></div>${(rows || []).length ? rows.map((row, index) => `<div class="activity-rank-row"><span class="activity-rank-index">${index + 1}</span><span class="mono" title="${esc(row.name)}">${esc(row.name)}</span><strong>${Number(row.count).toLocaleString()}</strong></div>`).join('') : '<div class="activity-no-data muted">暂无记录</div>'}</section>`;
  $('activity-body').innerHTML = `
    <div class="cards activity-metrics">
      <div class="card metric-primary"><div class="metric-title">域名访问次数</div><div class="metric-value">${Number(s.domain_hits || 0).toLocaleString()}</div></div>
      <div class="card"><div class="metric-title">访问域名数</div><div class="metric-value">${Number(s.unique_domains || 0).toLocaleString()}</div></div>
      <div class="card"><div class="metric-title">来源 IP 数</div><div class="metric-value">${Number(s.unique_ips || 0).toLocaleString()}</div></div>
      <div class="card"><div class="metric-title">最近日期</div><div class="activity-last">${s.last_date ? esc(s.last_date) : '暂无'}</div></div>
    </div>
    <section class="card activity-chart"><div class="card-head"><h3>每日域名访问趋势</h3><span class="muted small">近 ${data.days} 天（保留 ${data.retention_days} 天）</span></div>${activityBars(data)}</section>
    <div class="activity-rankings">${ranking('域名 Top 排行', data.domains)}${ranking('来源 IP Top 排行', data.sources)}</div>`;
}

function renderLogs() {
  $('content').innerHTML = `<section class="card table-card">${state.logs.length ? `<div class="table-scroll"><table><thead><tr><th>时间（${tzName()}）</th><th>操作者</th><th>操作</th><th>详情</th></tr></thead><tbody>${state.logs.map(l => `<tr><td>${stamp(l.ts)}</td><td class="mono">${esc(l.actor.length > 18 ? l.actor.slice(0, 16) + '…' : l.actor)}</td><td class="log-action">${esc(l.action)}</td><td class="log-detail">${esc(l.detail)}</td></tr>`).join('')}</tbody></table></div>` : empty('暂无操作记录')}</section>`;
}

function renderUpdateStatus() {
  const info = state.updateInfo;
  if (!info) return `<p class="form-help">当前版本：<strong>v${esc(state.session?.version || '')}</strong>。点击下方按钮从 GitHub 检查最新版本。</p>`;
  if (!info.can_write) return `<p class="form-error">当前版本 v${esc(info.current_version)}，远端版本 v${esc(info.remote_version)}。当前进程无写权限，无法在线更新。</p>`;
  if (info.same_content) return `<p class="form-help">当前版本：<strong>v${esc(info.current_version)}</strong>（已与远端 v${esc(info.remote_version)} 版本号相同）。</p>`;
  return `<p class="form-help">当前版本：<strong>v${esc(info.current_version)}</strong> → 发现新版：<strong>v${esc(info.remote_version)}</strong>（摘要 <span class="mono">${esc(info.remote_sha256.slice(0, 12))}</span>）。更新前会自动备份旧版并进行数据库自检。</p>`;
}

function renderSettings() {
  const info = state.updateInfo;
  const canApply = Boolean(info && info.can_write);
  $('content').innerHTML = `<div class="settings-grid">
    <section class="card"><div class="card-head"><div><h3>修改管理员密码</h3><p>修改后，所有已登录会话都会退出。</p></div></div>
      <form id="password-form">
        <label>当前密码<input name="old_password" type="password" required autocomplete="current-password" maxlength="256"></label>
        <label>新密码<input name="new_password" type="password" required minlength="12" maxlength="256" autocomplete="new-password" placeholder="至少 12 个字符"></label>
        <label>再次输入新密码<input name="confirm_password" type="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
        <div class="form-footer"><button class="primary" type="submit">更新密码</button></div>
      </form>
    </section>
    <div class="form-grid">
      <section class="card"><div class="card-head"><div><h3>中控面板更新</h3></div></div><div id="update-status">${renderUpdateStatus()}</div>
        <div class="form-footer"><button type="button" data-action="check-update">检查更新</button><button type="button" class="primary" data-action="apply-update" ${canApply ? '' : 'disabled'}>${info && info.same_content ? '强制重新安装' : '立即更新并重启'}</button></div>
      </section>
      <section class="card"><div class="card-head"><div><h3>数据备份</h3></div></div><p class="muted">备份包含代理认证资料，请妥善保管。</p><div class="form-footer"><a class="inline-link" href="/api/admin/backup">下载数据库备份 ↓</a></div></section>
      <section class="card"><div class="card-head"><div><h3>统计时区</h3></div></div>
        <form id="timezone-form">
          <label>时区偏移（分钟）<input name="timezone_offset" type="number" min="-720" max="840" step="15" value="${Number(state.settings.timezone_offset)}" required></label>
          <p class="form-help">UTC+8 = 480；UTC = 0。流量明细按天保留 180 天。</p>
          <div class="form-footer"><button type="submit">保存时区</button></div>
        </form>
      </section>
      <section class="card"><div class="card-head"><h3>行为记录保留</h3></div>
        <form id="activity-retention-form">
          <label>保留天数（1–90 天）<input name="activity_retention_days" type="number" min="1" max="90" value="${Number(state.settings.activity_retention_days || 30)}" required></label>
          <div class="form-footer"><button type="submit">保存期限</button></div>
        </form>
      </section>
    </div>
  </div>`;
}

function render() {
  let status = state.view === 'overview' ? state.overview : null;
  if (state.view === 'nodes' || state.view === 'users') {
    const active = state.nodes.filter(node => node.status === 'active');
    status = {
      pending_nodes: state.nodes.filter(node => node.status === 'unjoined').length,
      unsynced_nodes: active.filter(node => node.revision !== node.applied_revision).length,
      error_nodes: active.filter(node => node.last_error).length,
    };
  }
  const messages = [];
  if (status?.pending_nodes) messages.push(`${status.pending_nodes} 台服务器等待接入。`);
  if (status?.unsynced_nodes) messages.push(`${status.unsynced_nodes} 台服务器的配置等待同步。`);
  if (status?.error_nodes) messages.push(`${status.error_nodes} 台服务器需要处理，请查看服务器详情。`);
  $('notice').hidden = !messages.length;
  $('notice').className = 'notice';
  $('notice').textContent = messages.join(' ');
  const renderers = {
    overview: renderOverview,
    users: renderUsers,
    nodes: renderNodes,
    subscriptions: renderSubscriptions,
    activity: renderActivity,
    logs: renderLogs,
    settings: renderSettings,
  };
  renderers[state.view]();
}

function setView(view, fetchNow = true) {
  if (!views[view]) return;
  if (fetchNow && view === state.view) return refresh(true);
  clearSyncFollowup();
  state.refreshTask?.controller.abort();
  state.refreshTask = null;
  state.view = view;
  state.settingsDirty = false;
  state.activityRetentionDirty = false;
  state.templatesDirty = false;
  location.hash = view;
  const [title, crumb] = views[view];
  $('page-title').textContent = title;
  $('crumb').textContent = crumb;
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('active', b.dataset.view === view));
  $('filter-bar').hidden = !['users', 'nodes', 'subscriptions'].includes(view);
  $('month-filter').hidden = view !== 'users';
  $('search').value = '';
  const searchLabel = view === 'subscriptions' ? '搜索用户名或订阅名称' : view === 'nodes' ? '搜索服务器名称或主机名' : '搜索用户名或服务器';
  $('search').placeholder = searchLabel;
  $('search').ariaLabel = searchLabel;
  $('page-actions').innerHTML = view === 'users'
    ? '<button class="primary" data-action="new-user">＋ 新增用户</button>'
    : view === 'nodes'
      ? '<button class="primary" data-action="new-node">＋ 添加服务器</button>'
      : view === 'overview'
        ? '<button data-action="refresh">刷新</button><button class="primary" data-action="new-node">＋ 接入服务器</button>'
        : '';
  render();
  if (fetchNow) return refresh(true);
}

async function refresh(force = false) {
  if (!state.session || (!force && (document.hidden || $('modal').open || state.view === 'settings'))) return false;
  if (state.refreshTask) {
    if (!force) return false;
    state.refreshTask.controller.abort();
  }
  const task = { view: state.view, epoch: state.epoch, controller: new AbortController() };
  state.refreshTask = task;
  const viewPaths = {
    overview: ['overview', 'users', 'traffic?days=7'],
    users: [state.userMonth ? 'users?month=' + encodeURIComponent(state.userMonth) : 'users', 'nodes'],
    nodes: ['nodes'],
    subscriptions: ['subscriptions'],
    activity: [activityPath()],
    logs: ['logs'],
    settings: ['settings'],
  };
  const paths = viewPaths[task.view].slice();
  if (!state.settingsLoaded && !paths.includes('settings')) paths.push('settings');
  try {
    const results = await Promise.all(paths.map(path => api('/api/admin/' + path, 'GET', undefined, { signal: task.controller.signal })));
    if (task !== state.refreshTask || task.epoch !== state.epoch || task.view !== state.view || !state.session) return false;
    paths.forEach((path, index) => {
      const data = results[index];
      const base = path.split('?')[0];
      if (path === 'overview') state.overview = data;
      else if (base === 'users') {
        state.users = data.users;
        state.userPeriod = data.period || null;
      } else if (path === 'nodes') state.nodes = data.nodes;
      else if (path === 'subscriptions') state.subscriptions = data.subscriptions;
      else if (base === 'activity') {
        state.activity = data;
        state.activityFilter.days = data.days;
      } else if (path === 'logs') state.logs = data.logs;
      else if (path === 'settings') {
        state.settings = data;
        state.settingsLoaded = true;
      } else state.chart = data;
      if (Number.isFinite(data.timezone_offset)) {
        state.settings = { ...state.settings, timezone_offset: data.timezone_offset };
      }
    });
    if (task.view === 'settings') {
      const tzInput = $('timezone-form')?.elements.namedItem('timezone_offset');
      if (tzInput && !state.settingsDirty) tzInput.value = state.settings.timezone_offset;
      const retInput = $('activity-retention-form')?.elements.namedItem('activity_retention_days');
      if (retInput && !state.activityRetentionDirty) retInput.value = state.settings.activity_retention_days;
      $('notice').hidden = true;
    } else if (task.view === 'subscriptions') {
      $('notice').hidden = true;
      renderSubscriptions(true);
      if (!state.templatesDirty) {
        const form = $('subscription-template-form');
        for (const key of ['node_name_template', 'clash_template']) {
          const input = form?.elements.namedItem(key);
          if (input) input.value = state.settings[key] || '';
        }
      }
    } else if (task.view === 'activity') {
      $('notice').hidden = true;
      renderActivity(true);
    } else {
      render();
    }
    $('last-refresh').textContent = '更新于 ' + stamp(Math.floor(Date.now() / 1000)).slice(11) + ' · ' + tzName();
    $('clock').textContent = stamp(Math.floor(Date.now() / 1000)).slice(0, 10);
    return true;
  } catch (error) {
    task.controller.abort();
    if (error.name !== 'AbortError' && task === state.refreshTask && task.epoch === state.epoch && state.session) {
      $('notice').hidden = false;
      $('notice').className = 'notice error';
      $('notice').textContent = error.message;
    }
    return false;
  } finally {
    if (state.refreshTask === task) {
      state.refreshTask = null;
      $('content').classList.toggle('is-loading', false);
    }
  }
}

function modal(title, body, large = false) {
  $('modal-title').textContent = title;
  $('modal-body').innerHTML = body;
  $('modal').className = large ? 'large' : '';
  if (!$('modal').open) $('modal').showModal();
}

function followSync() {
  clearSyncFollowup();
  toast('已保存，节点将在约 60 秒内自动同步');
}

function clearTraffic() {
  state.trafficTask?.controller.abort();
  state.trafficTask = null;
  state.trafficUser = null;
}

function clearSubscription() {
  state.subscriptionTask?.controller.abort();
  state.subscriptionTask = null;
}

function closeModal() {
  clearTraffic();
  clearSubscription();
  if ($('modal').open) $('modal').close();
  $('modal-body').innerHTML = '';
}

function localDateTime(value) {
  if (!value) return '';
  const date = new Date(Number(value) * 1000);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function renderSubscription(data) {
  const origin = (state.session.origin || location.origin).replace(/\/$/, '');
  const allowed = data.enabled && !data.quota_blocked && data.nodes_count > 0 && data.subscription_enabled !== false && !data.subscription_expired;
  const url = origin + data.url;
  const links = [['自动识别', 'universal', data.url], ['Clash / Mihomo', 'clash', data.clash], ['V2Ray', 'v2ray', data.v2ray]]
    .filter(([, , path]) => path)
    .map(([label, key, path]) => `<section class="subscription-link"><div class="copy-row"><strong>${label}</strong><button data-action="copy" data-target="sub-${key}">复制链接</button></div><div class="code-box" id="sub-${key}">${esc(origin + path)}</div></section>`).join('');
  const downloadRow = allowed ? `<div class="subscription-download-row"><label for="subscription-format">下载格式</label><select id="subscription-format"><option value="clash">Clash / Mihomo</option><option value="v2ray">V2Ray</option></select><a id="subscription-download" class="inline-link" data-url="${esc(url)}" href="${esc(url + '?format=clash')}" download>下载</a></div>` : '';
  const warning = data.subscription_enabled === false ? '订阅已失效' : data.subscription_expired ? '订阅已过期' : !data.enabled ? '用户已禁用' : data.quota_blocked ? '流量额度已用尽' : '';
  modal(data.name + ' · 订阅', `
    <div class="subscription-summary"><span>${data.nodes_count} 个节点</span><span>${data.quota_period === 'monthly' ? '每月额度' : '累计额度'}</span></div>
    ${warning ? `<div class="notice">${warning}</div>` : ''}
    <div class="detail-metrics"><div><span>已用</span><strong>${bytes(data.quota_used)}</strong></div><div><span>额度</span><strong>${data.quota_bytes ? bytes(data.quota_bytes) : '不限'}</strong></div><div><span>剩余</span><strong>${data.quota_remaining === null ? '不限' : bytes(data.quota_remaining)}</strong></div></div>
    <div class="form-grid">${links}${downloadRow}</div>
    ${data.missing.length ? `<p class="form-help">以下入口缺少订阅信息，请更新节点端脚本并同步：${data.missing.map(esc).join('、')}</p>` : ''}
    ${data.quota_reset && data.quota_bytes ? `<p class="form-help">下次重置：${stamp(data.quota_reset)}（${tzName()}）</p>` : ''}
    <form id="subscription-form" data-id="${esc(data.id)}" class="form-grid subscription-settings">
      <div class="form-row"><label>订阅名称<input name="subscription_name" value="${esc(data.subscription_name || 'plzquick')}" maxlength="80" required></label><label>过期时间（本机时区）<input name="subscription_expires_at" type="datetime-local" value="${localDateTime(data.subscription_expires_at)}"></label></div>
      <label class="checkbox-label"><input name="subscription_enabled" type="checkbox" ${data.subscription_enabled !== false ? 'checked' : ''}>启用订阅链接</label>
      <div class="form-footer"><button type="button" class="danger" data-action="invalidate-subscription" data-id="${esc(data.id)}" ${data.subscription_enabled === false ? 'disabled' : ''}>立即失效</button><button type="submit" class="primary">保存设置</button></div>
    </form>
    <p class="form-help">到期或失效仅停止订阅更新，已导入节点仍可连接；停用用户可撤销连接授权。</p>
    <div class="form-footer"><button class="danger" data-action="reset-subscription" data-id="${esc(data.id)}">重置订阅链接</button><button data-action="close-modal">关闭</button></div>`);
}

async function showSubscription(uid, update = null) {
  clearSubscription();
  const task = { controller: new AbortController(), epoch: state.epoch };
  state.subscriptionTask = task;
  if (!update) modal('用户订阅', '<p role="status">正在读取订阅…</p>');
  try {
    const body = update === true ? { reset: true } : update;
    const data = await api('/api/admin/users/' + encodeURIComponent(uid) + '/subscription', body ? 'POST' : 'GET', body || undefined, { signal: task.controller.signal });
    if (state.subscriptionTask !== task || task.epoch !== state.epoch || !$('modal').open) return false;
    renderSubscription(data);
    state.subscriptions = state.subscriptions.map(item => item.id === uid ? data : item);
    if (state.view === 'subscriptions') renderSubscriptions(true);
    return true;
  } catch (error) {
    if (error.name !== 'AbortError' && state.subscriptionTask === task && $('modal').open) toast(error.message, true);
    return false;
  } finally {
    if (state.subscriptionTask === task) state.subscriptionTask = null;
  }
}

function userForm(user = null) {
  const active = state.nodes.filter(n => n.status === 'active');
  const credField = (label, id, name, val) => user
    ? `<label>${label}<div class="password-wrap"><input id="${id}" name="${name}" type="password" value="${esc(val || '')}" autocomplete="new-password" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="留空保持不变"><button type="button" data-action="show-secret" data-target="${id}">显示</button></div></label>`
    : `<label>${label}<input id="${id}" name="${name}" type="text" value="" autocomplete="off" spellcheck="false" placeholder="留空自动生成"></label>`;
  modal(user ? '编辑用户' : '新增用户', `<form id="user-form" class="form-grid" data-id="${esc(user?.id || '')}" autocomplete="off">
    <label>用户名<input name="name" value="${esc(user?.name || '')}" pattern="[A-Za-z0-9]{1,32}" maxlength="32" required autocomplete="off" spellcheck="false" placeholder="例如 alice"><p class="form-help">1–32 位英文字母或数字。</p></label>
    <div class="form-row">
      ${credField('UUID', 'user-uuid', 'uuid', user?.uuid)}
      ${credField('TUIC 密码', 'user-tuic', 'tuic_pass', user?.tuic_pass)}
    </div>
    <div class="form-row">
      ${credField('SS-2022 用户密钥', 'user-ss2022', 'ss2022_pass', user?.ss2022_pass)}
      ${credField('Snell UserKey', 'user-snell', 'snell_userkey', user?.snell_userkey)}
    </div>
    <div class="form-row">
      <label>流量额度（GiB）<input name="quota_gib" type="number" min="0" max="8388607" step="any" required value="${Number(user?.quota_bytes || 0) / 1073741824}"></label>
      <label>额度周期<select name="quota_period"><option value="monthly" ${!user || user.quota_period === 'monthly' ? 'selected' : ''}>每月重置</option><option value="total" ${user?.quota_period === 'total' ? 'selected' : ''}>累计总额</option></select></label>
    </div>
    <p class="form-help">上传＋下载合计，0 为不限额。</p>
    <label class="checkbox-label"><input name="enabled" type="checkbox" ${!user || user.enabled ? 'checked' : ''}>启用此用户</label>
    <div><div class="choice-head"><label>授权服务器</label>${active.length > 1 ? '<div class="choice-actions"><button type="button" class="text-button" data-action="check-all" data-target="user-nodes-choice">全选</button><button type="button" class="text-button" data-action="check-none" data-target="user-nodes-choice">清空</button></div>' : ''}</div><div id="user-nodes-choice" class="node-choice">${active.length ? active.map(n => `<label><input type="checkbox" name="node_ids" value="${n.id}" ${user?.node_ids.includes(n.id) ? 'checked' : ''}>${esc(n.name)}<small>${n.online ? '在线' : '离线'}</small></label>`).join('') : '<p class="muted small">暂无服务器，可稍后授权。</p>'}</div></div>
    ${user ? '<p class="inline-note">修改认证资料后，需同步更新客户端。</p>' : ''}
    <div class="form-footer">${user ? `<button type="button" class="danger" data-action="reset-user" data-id="${user.id}">重置认证凭据</button>` : ''}<button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">保存用户</button></div>
  </form>`);
}

function nodeUsersForm(node) {
  if (!node) return;
  const selected = new Set(node.user_ids || []);
  const users = state.users.filter(u => !u.deleted);
  modal(node.name + ' · 授权用户', `<form id="node-users-form" class="form-grid" data-id="${esc(node.id)}">
    <div><div class="choice-head"><label>授权用户</label>${users.length ? '<div class="choice-actions"><button type="button" class="text-button" data-action="check-all" data-target="node-users-choice">全选</button><button type="button" class="text-button" data-action="check-none" data-target="node-users-choice">清空</button></div>' : ''}</div><div id="node-users-choice" class="node-choice">${users.length ? users.map(u => `<label><input type="checkbox" name="user_ids" value="${esc(u.id)}" ${selected.has(u.id) ? 'checked' : ''}>${esc(u.name)}<small>${u.enabled ? (u.quota_blocked ? '额度用尽' : '已启用') : '已禁用'}</small></label>`).join('') : '<p class="muted small">暂无用户，请先新增用户。</p>'}</div><p class="form-help">勾选允许使用此服务器的用户；保存后节点将在约 60 秒内自动同步。</p></div>
    <div class="form-footer"><button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">保存授权</button></div>
  </form>`);
}

function newNode() {
  modal('添加服务器', `<form id="node-form" class="form-grid"><label>服务器名称<input name="name" required maxlength="80" placeholder="例如 香港 01"></label><p class="inline-note">接入码 10 分钟内有效。</p><div class="form-footer"><button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">生成连接信息</button></div></form>`);
}

function showJoin(data) {
  const connectLine = (state.session.origin || location.origin).replace(/\/$/, '') + '|' + data.join_code;
  modal('连接 ' + data.name, `<div class="form-grid"><div><div class="copy-row"><span>一键连接信息</span><button class="primary" data-action="copy" data-target="join-line">复制整句</button></div><div id="join-line" class="code-box">${esc(connectLine)}</div><p class="form-help">有效期至 ${stamp(data.expires_at)}（${tzName()}）。</p></div><div class="inline-note">在节点执行 <strong>sb</strong> →「中控连接管理」→选择连接，粘贴上方连接信息。</div><div class="form-footer"><button class="primary" data-action="join-done">完成</button></div></div>`);
}

function renameNode(node) {
  if (!node) return;
  modal('修改服务器名称', `<form id="rename-node-form" data-id="${esc(node.id)}" class="form-grid"><label>服务器名称<input name="name" value="${esc(node.name)}" maxlength="80" required autofocus></label><div class="form-footer"><button type="button" data-action="close-modal">取消</button><button type="submit" class="primary">保存名称</button></div></form>`);
}

function renderTraffic(user, data) {
  const period = data.period;
  modal((user?.name || '用户') + ' · 月度流量', `
    <div class="traffic-toolbar"><div><h3>${monthLabel(period.month)}</h3><p>${tzName()}</p></div><label class="month-picker">统计月份<select id="traffic-month" aria-label="详情统计月份">${monthOptions(period)}</select></label></div>
    <p id="traffic-status" class="form-error" role="status" hidden></p>
    <div id="traffic-data">
      <div class="detail-metrics"><div><span>月度上传</span><strong class="traffic-up">${bytes(period.up)}</strong></div><div><span>月度下载</span><strong class="traffic-down">${bytes(period.down)}</strong></div><div><span>月度合计</span><strong>${bytes(period.total)}</strong></div></div>
      <div class="card-head"><div><h3>每日流量</h3></div></div><div id="detail-chart"></div>
      <div class="section-header"><h3>服务器流量</h3></div>
      ${data.by_node.length ? `<div class="table-scroll"><table><thead><tr><th>服务器</th><th>上传</th><th>下载</th><th>合计</th></tr></thead><tbody>${data.by_node.map(node => `<tr><td>${esc(node.name)}</td><td class="traffic-up">${bytes(node.up)}</td><td class="traffic-down">${bytes(node.down)}</td><td><strong>${bytes(node.total)}</strong></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">此月没有上报记录。</p>'}
      ${periodNote(period)}<p class="form-help">历史累计：上传 ${bytes(data.lifetime.up)} · 下载 ${bytes(data.lifetime.down)} · 合计 ${bytes(data.lifetime.total)}。</p>
    </div>`, true);
  const today = stamp(Date.now() / 1000).slice(0, 10);
  drawChart('detail-chart', data.daily.filter(row => row.date <= today), true);
}

async function showTraffic(uid, selectedMonth) {
  selectedMonth = selectedMonth || (state.view === 'users' ? state.userMonth : '') || 'latest';
  state.trafficTask?.controller.abort();
  const task = { uid, controller: new AbortController(), epoch: state.epoch };
  state.trafficTask = task;
  const user = state.users.find(u => u.id === uid);
  if (state.trafficUser !== uid || !$('modal').open) modal((user?.name || '用户') + ' · 月度流量', '<p id="traffic-status" role="status">正在读取流量…</p>', true);
  state.trafficUser = uid;
  const status = $('traffic-status');
  if (status) { status.hidden = false; status.textContent = '正在读取流量…'; }
  if ($('traffic-data')) $('traffic-data').hidden = true;
  try {
    const data = await api('/api/admin/traffic?user_id=' + encodeURIComponent(uid) + '&month=' + encodeURIComponent(selectedMonth), 'GET', undefined, { signal: task.controller.signal });
    if (task !== state.trafficTask || task.epoch !== state.epoch || !$('modal').open) return false;
    if (Number.isFinite(data.timezone_offset)) state.settings.timezone_offset = data.timezone_offset;
    renderTraffic(user, data);
    return true;
  } catch (error) {
    if (error.name !== 'AbortError' && task === state.trafficTask && $('modal').open && $('traffic-status')) {
      $('traffic-status').hidden = false;
      $('traffic-status').textContent = error.message;
    }
    return false;
  } finally {
    if (state.trafficTask === task) state.trafficTask = null;
  }
}

function nodeDetail(n) {
  const failover = n.inbounds.filter(i => i.failover);
  modal(n.name + ' · 详情', `<div class="form-grid">
    <div>${nodeBadge(n)}</div>
    <div class="node-line"><span>服务器 ID</span><b class="mono">${esc(n.id)}</b></div>
    <div class="node-line"><span>主机名</span><b>${esc(n.hostname || '—')}</b></div>
    <div class="node-line"><span>Agent 版本</span><b>${esc(n.agent_version || '—')}</b></div>
    <div class="node-line"><span>最后心跳</span><b>${stamp(n.last_seen)}</b></div>
    <div class="node-line"><span>已应用 / 目标版本</span><b>${n.applied_revision} / ${n.revision}</b></div>
    ${n.last_error ? `<div class="node-error">${esc(n.last_error)}</div>` : ''}
    <div><h3>最近同步的入口信息</h3>${n.inbounds.length ? `<div class="table-scroll"><table><thead><tr><th>名称</th><th>类型</th><th>地址</th><th>端口</th><th>SNI</th></tr></thead><tbody>${n.inbounds.map(i => `<tr><td>${esc(i.name)}</td><td>${esc(i.type)}</td><td>${esc(i.server || '—')}</td><td>${Number(i.port)}</td><td>${esc(i.sni || '—')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small">暂无入口节点。</p>'}</div>
    ${failover.length ? `<div><h3>主备落地（最近同步）</h3>${failover.map(i => `<div class="node-line"><span>${esc(i.name)}</span><b>${n.online ? esc(i.failover) : '状态已过期'}</b></div>`).join('')}</div>` : ''}
    ${['revoked', 'detached'].includes(n.status) ? '<p class="inline-note">中控已停止接受此服务器的同步。服务器上保留的代理配置可能仍在运行，需在节点本机确认。</p>' : ''}
    <div class="form-footer"><button data-action="close-modal">关闭</button></div>
  </div>`, true);
}

async function handleUIAction(key, button) {
  if (key === 'show-secret') {
    const input = $(button.dataset.target);
    input.type = input.type === 'password' ? 'text' : 'password';
    button.textContent = input.type === 'password' ? '显示' : '隐藏';
  } else if (key === 'copy') {
    const target = $(button.dataset.target);
    try {
      await navigator.clipboard.writeText(target.textContent);
      toast('已复制');
    } catch {
      const range = document.createRange();
      range.selectNodeContents(target);
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      toast('已选中，请使用系统复制命令');
    }
  } else if (key === 'close-modal') {
    closeModal();
  } else if (key === 'join-done') {
    closeModal();
    setView('nodes');
  } else if (key === 'check-all' || key === 'check-none') {
    const box = $(button.dataset.target);
    if (box) box.querySelectorAll('input[type="checkbox"]').forEach(cb => { cb.checked = key === 'check-all'; });
  } else if (key === 'reset-templates') {
    const form = $('subscription-template-form');
    if (!form) return;
    if (!state.settings.default_clash_template) {
      toast('正在读取默认模板，请稍后再试', true);
      return;
    }
    const nameInput = form.elements.namedItem('node_name_template');
    const clashInput = form.elements.namedItem('clash_template');
    if (nameInput) nameInput.value = state.settings.default_node_name_template || '{{server}} · {{inbound}}';
    if (clashInput) clashInput.value = state.settings.default_clash_template;
    state.templatesDirty = true;
    toast('已填入默认模板，请点击「保存模板」保存');
  }
}

async function handleUserAction(key, id) {
  if (key === 'new-user') {
    state.nodes = (await api('/api/admin/nodes')).nodes;
    userForm();
  } else if (key === 'edit-user' || key === 'quota-user') {
    const [user, nodes] = await Promise.all([api('/api/admin/users/' + id), api('/api/admin/nodes')]);
    state.nodes = nodes.nodes;
    userForm(user);
    if (key === 'quota-user') document.querySelector('#user-form input[name="quota_gib"]')?.focus();
  } else if (key === 'activity-user') {
    state.activityFilter = { ...state.activityFilter, user_id: id };
    state.activity = null;
    await setView('activity');
  } else if (key === 'traffic') {
    await showTraffic(id);
  } else if (key === 'toggle-user') {
    const u = state.users.find(x => x.id === id);
    if (!u.enabled || confirm('禁用 ' + u.name + '？')) {
      await api('/api/admin/users/' + id, 'POST', { enabled: !u.enabled });
      toast('用户状态已保存');
      await refresh(true);
      followSync();
    }
  } else if (key === 'delete-user') {
    const u = state.users.find(x => x.id === id);
    if (confirm('彻底删除 ' + u.name + '？用户、流量记录和订阅链接将一并清除。')) {
      await api('/api/admin/users/' + id, 'DELETE', {});
      toast('用户和相关数据已删除');
      await refresh(true);
      followSync();
    }
  } else if (key === 'reset-user') {
    if (confirm('重置 UUID、TUIC 密码、SS-2022 密钥和 Snell UserKey？此用户所有客户端都需要更新认证资料。')) {
      await api('/api/admin/users/' + id, 'POST', { reset_credentials: true });
      userForm(await api('/api/admin/users/' + id));
      toast('认证凭据已重置，请更新客户端');
      await refresh(true);
    }
  }
}

async function handleSubscriptionAction(key, id) {
  if (key === 'subscription') await showSubscription(id);
  else if (key === 'reset-subscription' && confirm('重置后旧订阅链接立即失效，继续？')) await showSubscription(id, true);
  else if (key === 'invalidate-subscription' && await showSubscription(id, { subscription_enabled: false })) toast('订阅链接已失效');
}

async function handleNodeAction(key, id) {
  if (key === 'new-node') newNode();
  else if (key === 'join-code') showJoin(await api('/api/admin/nodes/' + id + '/join-code', 'POST', {}));
  else if (key === 'rename-node') renameNode(state.nodes.find(n => n.id === id));
  else if (key === 'node-detail') nodeDetail(state.nodes.find(n => n.id === id));
  else if (key === 'node-users') {
    const [usersData, nodesData] = await Promise.all([api('/api/admin/users'), api('/api/admin/nodes')]);
    state.users = usersData.users;
    state.nodes = nodesData.nodes;
    nodeUsersForm(state.nodes.find(n => n.id === id));
  } else {
    const changes = {
      'delete-node': ['', '归档并撤销此服务器授权？保留历史流量。离线代理可能仍在运行。'],
      'restore-node': ['restore', '恢复为未绑定服务器？需要重新签发接入码。'],
      'revoke-node': ['revoke', '解绑并停用此服务器授权？保留历史流量。离线代理可能仍在运行。'],
    };
    const [sub, tip] = changes[key];
    if (!confirm(tip)) return;
    await api('/api/admin/nodes/' + id + (sub ? '/' + sub : ''), sub ? 'POST' : 'DELETE', {});
    toast('操作已提交');
    await refresh(true);
  }
}

async function handleUpdateAction(key) {
  const box = $('update-status');
  if (key === 'check-update') {
    if (box) box.innerHTML = '<p class="form-help">正在连接远端检查最新版本…</p>';
    state.updateInfo = await api('/api/admin/update/check', 'GET', undefined, { timeout: 40000 });
    if (box) box.innerHTML = renderUpdateStatus();
    const apply = document.querySelector('[data-action="apply-update"]');
    if (apply) {
      apply.disabled = !state.updateInfo.can_write;
      apply.textContent = state.updateInfo.same_content ? '强制重新安装' : '立即更新并重启';
    }
    toast(state.updateInfo.same_content ? '当前已是最新版本' : '发现新版本 v' + state.updateInfo.remote_version);
    return;
  }
  const info = state.updateInfo;
  if (!info) throw new Error('请先点击「检查更新」');
  const tip = info.same_content
    ? '远端与当前一致，确认强制重新安装并重启中控服务？'
    : `确认将中控从 v${info.current_version} 更新到 v${info.remote_version} 并重启服务？数据库会完整保留。`;
  if (!confirm(tip)) return;
  if (box) box.innerHTML = '<p class="form-help">正在下载、自检并应用更新…</p>';
  const res = await api('/api/admin/update/apply', 'POST', { expected_sha256: info.remote_sha256 }, { timeout: 135000 });
  toast('更新已写入，正在重启中控服务…');
  if (box) box.innerHTML = `<p class="form-help">已更新至 v${esc(res.new_version)}，正在等待服务重启恢复…</p>`;
  for (let i = 0; i < 25; i++) {
    await new Promise(r => setTimeout(r, 800));
    const hc = new AbortController();
    const ht = setTimeout(() => hc.abort(), 3000);
    try {
      const h = await fetch('/healthz', { cache: 'no-store', signal: hc.signal });
      if (h.ok) {
        const status = await h.json();
        if (status.instance && status.instance !== res.instance && status.version === res.new_version) {
          location.reload();
          return;
        }
      }
    } catch {
      // Waiting for service restart.
    } finally {
      clearTimeout(ht);
    }
  }
  if (box) box.textContent = '未确认新进程。请检查中控服务日志和 /healthz 返回的版本 ' + res.new_version;
  toast('服务重启尚未确认', true);
}

async function action(button) {
  const key = button.dataset.action;
  const id = button.dataset.id;
  if (!key) return;
  if (['show-secret', 'copy', 'close-modal', 'join-done', 'check-all', 'check-none', 'reset-templates'].includes(key)) {
    await handleUIAction(key, button);
    return;
  }
  button.disabled = true;
  try {
    if (key === 'refresh' && await refresh(true)) toast('已刷新');
    else if (['new-user', 'edit-user', 'quota-user', 'activity-user', 'traffic', 'toggle-user', 'delete-user', 'reset-user'].includes(key)) await handleUserAction(key, id);
    else if (['subscription', 'reset-subscription', 'invalidate-subscription'].includes(key)) await handleSubscriptionAction(key, id);
    else if (['new-node', 'join-code', 'rename-node', 'node-detail', 'node-users', 'delete-node', 'restore-node', 'revoke-node'].includes(key)) await handleNodeAction(key, id);
    else if (['check-update', 'apply-update'].includes(key)) await handleUpdateAction(key);
  } catch (error) {
    if (error.name !== 'AbortError') toast(error.message, true);
  } finally {
    button.disabled = false;
  }
}

async function submitLoginForm(form, data) {
  $('login-error').textContent = '';
  state.session = await api('/api/auth/login', 'POST', { username: data.get('username'), password: data.get('password') });
  state.session.origin = location.origin;
  form.reset();
  showApp();
  await refresh(true);
}

async function submitUserForm(form, data) {
  const gib = Number(data.get('quota_gib'));
  const quota = Math.round(gib * 1073741824);
  if (!Number.isFinite(gib) || gib < 0 || !Number.isSafeInteger(quota)) throw new Error('请输入有效的流量额度');
  const body = {
    quota_bytes: quota,
    quota_period: data.get('quota_period') || 'monthly',
    name: data.get('name'),
    uuid: data.get('uuid'),
    tuic_pass: data.get('tuic_pass'),
    ss2022_pass: data.get('ss2022_pass'),
    snell_userkey: data.get('snell_userkey'),
    enabled: data.has('enabled'),
    node_ids: data.getAll('node_ids'),
  };
  const result = await api('/api/admin/users' + (form.dataset.id ? '/' + form.dataset.id : ''), 'POST', body);
  closeModal();
  toast(result.requires_sync ? '设置已提交，节点将在约 60 秒内自动同步' : '用户设置已保存');
  await refresh(true);
}

async function submitSubscriptionForm(form, data) {
  const expiration = data.get('subscription_expires_at');
  const expires = expiration ? Math.floor(new Date(expiration).getTime() / 1000) : 0;
  if (!Number.isSafeInteger(expires) || expires < 0) throw new Error('请输入有效的过期时间');
  const ok = await showSubscription(form.dataset.id, {
    subscription_name: data.get('subscription_name'),
    subscription_enabled: data.has('subscription_enabled'),
    subscription_expires_at: expires,
  });
  if (ok) toast('订阅设置已保存');
}

async function submitSettingsForm(form, data) {
  if (form.id === 'password-form') {
    if (data.get('new_password') !== data.get('confirm_password')) throw new Error('两次输入的新密码不一致');
    await api('/api/admin/password', 'POST', { old_password: data.get('old_password'), new_password: data.get('new_password') });
    showLogin();
    toast('密码已更新，请重新登录');
  } else if (form.id === 'timezone-form') {
    const offset = Number(data.get('timezone_offset'));
    await api('/api/admin/settings', 'POST', { timezone_offset: offset });
    state.settings = { ...state.settings, timezone_offset: offset };
    state.settingsLoaded = true;
    state.settingsDirty = Number(form.elements.namedItem('timezone_offset').value) !== offset;
    toast('统计时区已更新');
    await refresh(true);
  } else if (form.id === 'activity-retention-form') {
    const body = { activity_retention_days: Number(data.get('activity_retention_days')) };
    await api('/api/admin/settings', 'POST', body);
    state.settings = { ...state.settings, ...body };
    state.activity = null;
    state.activityRetentionDirty = Number(form.elements.namedItem('activity_retention_days').value) !== body.activity_retention_days;
    toast('行为保留期限已保存');
  } else if (form.id === 'subscription-template-form') {
    const body = { node_name_template: data.get('node_name_template'), clash_template: data.get('clash_template') };
    await api('/api/admin/settings', 'POST', body);
    state.settings = { ...state.settings, ...body };
    state.settingsLoaded = true;
    state.templatesDirty = false;
    toast('订阅模板已保存');
  }
}

async function handleFormSubmit(event) {
  const form = event.target;
  const known = ['login-form', 'user-form', 'node-form', 'rename-node-form', 'node-users-form', 'password-form', 'timezone-form', 'subscription-form', 'subscription-template-form', 'activity-filter-form', 'activity-retention-form'];
  if (!known.includes(form.id)) return;
  event.preventDefault();
  const submit = form.querySelector('button[type="submit"]');
  if (submit) submit.disabled = true;
  try {
    const data = new FormData(form);
    if (form.id === 'login-form') await submitLoginForm(form, data);
    else if (form.id === 'user-form') await submitUserForm(form, data);
    else if (form.id === 'subscription-form') await submitSubscriptionForm(form, data);
    else if (form.id === 'activity-filter-form') {
      state.activityFilter = { user_id: data.get('user_id') || '', node_id: data.get('node_id') || '', days: Number(data.get('days')), q: data.get('q') || '' };
      await refresh(true);
    } else if (form.id === 'node-form') {
      showJoin(await api('/api/admin/nodes', 'POST', { name: data.get('name') }));
      await refresh(true);
    } else if (form.id === 'rename-node-form') {
      await api('/api/admin/nodes/' + form.dataset.id, 'POST', { name: data.get('name') });
      closeModal();
      toast('服务器名称已更新');
      await refresh(true);
    } else if (form.id === 'node-users-form') {
      const result = await api('/api/admin/nodes/' + form.dataset.id + '/users', 'POST', { user_ids: data.getAll('user_ids') });
      closeModal();
      toast(result.requires_sync ? '授权已提交，节点将在约 60 秒内自动同步' : '服务器授权已保存');
      await refresh(true);
    } else {
      await submitSettingsForm(form, data);
    }
  } catch (error) {
    if (error.name !== 'AbortError') {
      if (form.id === 'login-form') $('login-error').textContent = error.message;
      else toast(error.message, true);
    }
  } finally {
    if (submit) submit.disabled = false;
  }
}

document.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button) return;
  if (button.dataset.view) {
    setView(button.dataset.view);
    return;
  }
  if (button.dataset.action) action(button);
});

document.addEventListener('submit', handleFormSubmit);

$('logout').addEventListener('click', async () => {
  try {
    await api('/api/auth/logout', 'POST', {});
    showLogin();
  } catch (error) {
    if (error.name !== 'AbortError') toast(error.message, true);
  }
});

$('close-modal').addEventListener('click', closeModal);
$('modal').addEventListener('click', e => {
  if (e.target === $('modal')) {
    const r = $('modal').getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) closeModal();
  }
});

$('search').addEventListener('input', () => {
  if (state.view === 'users') renderUsers();
  else if (state.view === 'subscriptions') renderSubscriptions(true);
  else renderNodes();
});

window.addEventListener('hashchange', () => {
  const view = location.hash.slice(1);
  if (state.session && views[view] && view !== state.view) setView(view);
});

let chartResizeTimer;
window.addEventListener('resize', () => {
  clearTimeout(chartResizeTimer);
  chartResizeTimer = setTimeout(() => {
    for (const id of ['overview-chart', 'detail-chart']) {
      const chart = $(id);
      if (chart?.chartRows) drawChart(id, chart.chartRows, chart.chartSplit);
    }
  }, 120);
});

$('modal').addEventListener('close', () => {
  clearTraffic();
  clearSubscription();
});

document.addEventListener('change', event => {
  if (event.target.id === 'user-month') {
    state.userMonth = event.target.value === state.userPeriod?.latest_month ? '' : event.target.value;
    $('content').classList.toggle('is-loading', true);
    refresh(true);
  }
  if (event.target.id === 'traffic-month' && state.trafficUser) showTraffic(state.trafficUser, event.target.value);
  if (event.target.id === 'subscription-format') {
    const link = $('subscription-download');
    if (link) link.href = link.dataset.url + '?format=' + encodeURIComponent(event.target.value);
  }
});

document.addEventListener('input', event => {
  if (event.target.form?.id === 'timezone-form') state.settingsDirty = true;
  if (event.target.form?.id === 'activity-retention-form') state.activityRetentionDirty = true;
  if (event.target.form?.id === 'subscription-template-form') state.templatesDirty = true;
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    state.refreshTask?.controller.abort();
    clearSyncFollowup();
  } else if (!$('modal').open && state.view !== 'settings') {
    refresh(true);
  }
});

(async () => {
  try {
    state.session = await api('/api/admin/session');
    showApp();
    await refresh(true);
  } catch (error) {
    if (error.name !== 'AbortError') showLogin();
  }
})();

setInterval(() => refresh(false), REFRESH_MS);
