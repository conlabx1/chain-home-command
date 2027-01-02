'use strict';
const byId = id => document.getElementById(id);
const embedded = byId('chain-home-snapshot');
const uiTokenStorageKey = 'chain_home_ui_token';
function storage(key, value, session = false) {
  try {
    const store = session ? window.sessionStorage : localStorage;
    if (value === undefined) return store.getItem(key);
    if (value) store.setItem(key, value);
    else store.removeItem(key);
  } catch (err) {
    console.debug('storage unavailable:', err);
  }
}
const readStore = key => storage(key), writeStore = (key, val) => storage(key, val);
const tokenMeta = document.querySelector('meta[name="chain-home-token"]');
let uiToken = tokenMeta?.content || storage(uiTokenStorageKey, undefined, true) || '';
const timeout = ms => typeof AbortSignal !== 'undefined' ? AbortSignal.timeout?.(ms) : undefined;
function post(action, request, signal) {
  const headers = {'Content-Type':'application/json', 'X-Chain-Home-Action':action};
  if (action !== 'unlock') headers['X-Chain-Home-Token'] = uiToken;
  return fetch('/api/' + action, {method:'POST', headers, body:JSON.stringify(request), signal});
}
const refreshIcon = byId('refresh').firstElementChild;
const project = byId('project');
const search = byId('search');
const theme = matchMedia('(prefers-color-scheme: dark)');
const poolLabel = name => name === 'anthropic-mythos' ? 'Fable/Mythos' : name;
let pendingForce = false, noticeUntil = 0;
let data, paused = false, loading = null, filter = '전체';
const pageController = typeof AbortController !== 'undefined' ? new AbortController() : null;
const listenOpts = pageController ? {signal: pageController.signal} : undefined;
let pendingRefresh = false;
const isLive = () => !embedded && data && data.mode === 'live';
const isAuthed = () => isLive() && Boolean(uiToken);
let unlocking = false;
function generateUnlockChallenge() {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') return '';
  const bytes = new Uint8Array(3);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
function extractBootstrapNonce() {
  if (typeof location === 'undefined' || !location.hash) return '';
  const match = /^#bootstrap=([0-9a-f]{64})$/.exec(location.hash);
  if (!match) return '';
  try {
    history.replaceState(null, '', (location.pathname || '/') + (location.search || ''));
  } catch (err) {
    console.debug('history.replaceState unavailable:', err);
  }
  return match[1];
}
function setUiAuth(token) {
  uiToken = token;
  storage(uiTokenStorageKey, token, true);
  if (tokenMeta) tokenMeta.content = token;
  renderedControls = null;
  if (data) display(data);
}
const clearUiAuth = () => setUiAuth('');
async function submitUnlock(payload) {
  if (embedded || (data && data.mode !== 'live') || unlocking) return;
  const native = payload.method === 'macos_approval';
  unlocking = true;
  renderUnlockControl();
  if (native) showNotice('승인 확인 코드: ' + payload.challenge + ' · macOS 승인 창의 코드와 일치할 때만 승인하세요.', 'ok', 50);
  try {
    const response = await post('unlock', payload);
    if (response.status === 501 && native) return promptToken('macOS 승인 창을 사용할 수 없습니다.');
    if (response.status === 429) return showNotice('잠금 해제 대기 중입니다. 잠시 후 다시 시도하세요.', '', 5);
    if (!response.ok) {
      const msg = payload.method === 'bootstrap'
        ? '부트스트랩 링크가 만료되었거나 이미 사용되었습니다. 제어 잠금 해제 버튼으로 다시 인증하세요.'
        : native ? '승인이 취소되었거나 잠금 해제에 실패했습니다.' : '토큰이 올바르지 않습니다.';
      return showNotice(msg, '', 5);
    }
    const result = await response.json();
    if (!result?.ok || typeof result.token !== 'string' || !result.token) throw Error('unlock');
    setUiAuth(result.token);
    if (unlockTokenInput) unlockTokenInput.value = '';
    showNotice('제어 잠금 해제 완료', 'ok');
  } catch {
    showNotice('잠금 해제 요청에 실패했습니다. 로컬 서버 연결을 확인하세요.', '', 5);
  } finally {
    unlocking = false;
    renderUnlockControl();
  }
}
function add(parent, tag, cls = '', value = '') {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = value;
  parent.append(el);
  return el;
}
function clear(id) {
  const el = byId(id);
  el.replaceChildren();
  return el;
}
function badge(parent, value, tone = '') {
  if (value) add(parent, 'span', 'badge ' + tone, value);
}
function empty(parent, icon, title, text, example) {
  const box = add(parent, 'div', 'empty');
  const svg = byId(icon).cloneNode(true);
  svg.removeAttribute('id');
  box.append(svg);
  add(box, 'h3', '', title);
  add(box, 'p', '', text);
  if (example) add(box, 'code', '', example);
}
function paint(parent, value, tone) {
  const gauge = add(parent, 'div', 'gauge');
  add(gauge, 'div', 'fill ' + tone).style.width = Math.max(0, Math.min(100, value || 0)) + '%';
  return gauge;
}
const current = () => embedded ? data.generatedAt : Math.floor(Date.now() / 1000);
const pad2 = n => String(n).padStart(2, '0');
const timestamp = sec => {
  const d = new Date(sec * 1000);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
};
const percent = n => n == null ? '미확인' : Math.round(n) + '%';
function duration(sec) {
  const n = Math.max(0, Math.floor(sec));
  return [Math.floor(n / 3600), Math.floor(n / 60) % 60, n % 60]
    .map(v => String(v).padStart(2, '0')).join(':');
}
function countdown(at) {
  if (!at) return '초기화 정보 없음';
  const left = at - current();
  if (left <= 0) return '초기화 시각 경과';
  const units = [[86400,'일'],[3600,'시간'],[60,'분'],[1,'초']];
  let n = left;
  const parts = [];
  for (const [size, unit] of units) {
    if (n >= size) parts.push(Math.floor(n / size) + unit);
    n %= size;
    if (parts.length === 2) break;
  }
  return parts.join(' ') + ' 후';
}
function ageLabel(sec) {
  const age = Math.max(0, current() - sec);
  if (age < 60) return '방금 전';
  if (age < 3600) return Math.floor(age / 60) + '분 전';
  if (age < 86400) return Math.floor(age / 3600) + '시간 전';
  return Math.floor(age / 86400) + '일 전';
}
function tick() {
  for (const el of document.querySelectorAll('[data-updated]')) {
    el.textContent = '최근 조회 ' + ageLabel(Number(el.dataset.updated));
  }
  for (const el of document.querySelectorAll('[data-start]')) {
    el.textContent = duration(current() - Number(el.dataset.start));
  }
  for (const el of document.querySelectorAll('[data-reset]')) {
    const at = Number(el.dataset.reset);
    el.textContent = el.className === 'expiry' ? (at <= current() ? '만료' : countdown(at) + ' 만료') : countdown(at);
  }
  if (noticeUntil && current() >= noticeUntil) { noticeUntil = 0; byId('notice').textContent = ''; byId('notice').className = 'wrap'; }
}
const quotaWindows = {
  '5h': { label: '5시간', remaining: 'fiveHourRemaining', resetsAt: 'fiveHourResetsAt', seconds: 18000 },
  weekly: { label: '주간', remaining: 'weeklyRemaining', resetsAt: 'weeklyResetsAt', seconds: 604800 }
};
function drawPool(parent, pool) {
  const pace = pool.pace || { status: 'unknown', routingAdjustment: 0 };
  const known = !pool.stale && !pool.inCooldown && pace.status && pace.status !== 'unknown';
  const period = pace.window === '5h' ? '5시간' : '주간';
  const window = quotaWindows[quotaWindow];
  const value = window ? pool[window.remaining] : pool.remainingPercent;
  const reset = window ? pool[window.resetsAt] : pool.cooldownUntil || pool.resetsAt;
  const tone = !window && pool.inCooldown ? 'bad' : value == null ? 'unknown'
    : value > 40 ? 'good' : value > 20 ? 'warn' : 'bad';
  const card = add(parent, 'article', 'pool ' + tone);
  const {poolBoost, engineBoosts} = poolBoosts(card, pool);
  const badges = add(card, 'div', 'pool-badges');
  if (pool.stale) badge(badges, '오래된 조회', 'warn');
  if (pool.inCooldown) badge(badges, '대기 중', 'bad');
  if (known) {
    if (pace.status === 'surplus') badge(badges, '잉여 · 적극 사용', 'blue');
    if (pace.status === 'balanced') badge(badges, '적정 페이스', 'good');
    if (pace.status === 'fast') badge(badges, '소진 빠름', 'warn');
  }
  const five = pool.fiveHourRemaining, week = pool.weeklyRemaining;
  const barKey = window ? quotaWindow : week != null && (five == null || week <= five)
    ? 'weekly' : five != null ? '5h' : null;
  const activeSpec = quotaWindows[barKey];
  const activeReset = activeSpec && pool[activeSpec.resetsAt];
  const amount = add(card, 'div', 'row');
  add(amount, 'span', 'amount', percent(value));
  if (value != null || window) add(amount, 'small', '', activeSpec && (window || !pool.inCooldown) ? activeSpec.label + ' 잔여' : '잔여');
  const gauge = paint(card, value, tone);
  const remainingTime = activeSpec && activeReset ? activeReset - current() : 0;
  const usePaceMarker = !window && known && barKey && pace.window === barKey && pace.remainingTimePercent != null;
  const timed = value != null && (window || (!pool.stale && !pool.inCooldown))
    && remainingTime > 0 && remainingTime <= activeSpec.seconds;
  const markerValue = usePaceMarker ? pace.remainingTimePercent : timed ? remainingTime / activeSpec.seconds * 100 : null;
  if (markerValue != null) {
    const pct = Math.max(0, Math.min(100, markerValue));
    const marker = add(gauge, 'span', 'marker');
    marker.style.left = pct + '%';
    const markerLabel = activeSpec ? activeSpec.label : period;
    gauge.title = marker.title = '세로선은 ' + markerLabel + ' 기준 남은 시간 비율('
      + percent(pct) + '), 막대는 ' + markerLabel + ' 남은 사용량입니다.';
  }
  const windows = add(card, 'div', 'meta');
  for (const [key, spec] of Object.entries(quotaWindows)) {
    add(windows, 'span', quotaWindow === key ? 'active-win' : '', spec.label + ' ' + percent(pool[spec.remaining]));
  }
  if (known && pace.burnRate != null) {
    const summary = add(card, 'div', 'meta');
    const slack = Math.round(pace.slackPercent);
    const sign = slack > 0 ? '+' : '';
    add(summary, 'span', '', `페이스 ${pace.burnRate.toFixed(2)}x (${period})`);
    add(summary, 'span', '', `여유 ${sign}${slack}%p` + (pace.weeklyProtected ? ' · 주간 보호' : ''));
  }
  const timer = add(card, 'small');
  if (reset) {
    timer.textContent = window ? window.label + ' 초기화 ' : pool.inCooldown ? '대기 종료 ' : '초기화 ';
    add(timer, 'span').dataset.reset = reset;
    timer.title = timestamp(reset);
  } else timer.textContent = (window ? window.label + ' ' : '') + countdown(reset);
  if (!window && pool.fiveHourResetsAt && pool.weeklyResetsAt && pool.fiveHourResetsAt !== pool.weeklyResetsAt) {
    timer.title = '5시간 ' + timestamp(pool.fiveHourResetsAt) + ' · 주간 ' + timestamp(pool.weeklyResetsAt);
  }
  const updated = add(card, 'small', '', pool.updatedAt > 0 ? '최근 조회 ' + ageLabel(pool.updatedAt) : '조회 이력 없음');
  if (pool.updatedAt > 0) {
    updated.dataset.updated = pool.updatedAt;
    updated.title = timestamp(pool.updatedAt);
  }
  const load = add(card, 'div', 'load');
  if (poolBoost) boostBadge(load, poolBoost);
  for (const eb of engineBoosts) boostBadge(load, eb);
  badge(load, '5시간 ' + pool.runs5h + '회 · 7일 ' + pool.runs7d + '회');
  if (pool.maxSlots != null) {
    const capacityTone = pool.maxSlots === 0 ? 'bad' : pool.availableSlots > 0 ? 'good' : 'warn';
    const reserved = pool.reservedSlots > 0 ? ' · 예약 ' + pool.reservedSlots : '';
    badge(load, '가동 ' + (pool.activeWorkers || 0) + ' · 추가 +' + pool.availableSlots + reserved, capacityTone);
  }
}
function quotas() {
  renderBoostControls();
  const pools = clear('pools');
  const standard = ['openai','agy-gemini','agy-3p','anthropic'];
  const active = data.pools.filter(p => standard.includes(p.pool) && !p.stale && !p.inCooldown
    && p.pace && p.pace.status && p.pace.status !== 'unknown');
  const fast = active.length > 0 && active.every(p => p.pace.status === 'fast');
  const advice = byId('paceAdvice');
  advice.className = fast ? 'badge warn' : '';
  advice.textContent = fast ? '활성 풀 소진 빠름 · 경량 작업은 lite/fast 권장' : '';
  const order = [...standard, 'anthropic-mythos'];
  const priority = p => order.includes(p.pool) ? order.indexOf(p.pool) : order.length;
  const visiblePools = data.pools.filter(p => {
    if (order.includes(p.pool)) return true;
    const hasReading = p.remainingPercent != null || p.fiveHourRemaining != null
      || p.weeklyRemaining != null || p.inCooldown || p.updatedAt > 0;
    const hasReadyEngine = data.engines.some(e => e.provider_pool === p.pool && e.available);
    return (data.boosts || []).some(b => b.pool === p.pool) || hasReading || hasReadyEngine || p.activeWorkers > 0 || p.reservedSlots > 0;
  });
  const activeWin = quotaWindows[quotaWindow];
  pools.className = visiblePools.some(p => { const v = activeWin ? p[activeWin.remaining] : p.remainingPercent; return (!activeWin && p.inCooldown) || p.stale || (v != null && v <= 20); }) ? 'has-alert' : '';
  visiblePools.slice().sort((a,b) => priority(a) - priority(b)).forEach(p => drawPool(pools,p));
  const engines = clear('engines');
  byId('ready').textContent = '사용 가능 ' + data.engines.filter(e => e.available).length + ' / ' + data.engines.length;
  for (const tier of ['lite','fast','deep','security','']) {
    const group = data.engines.filter(e => e.tier === tier);
    if (!tier && !group.length) continue;
    const row = add(engines, 'div', 'tier-row');
    add(row, 'span', 'tier mono', tier || '폴백');
    const chips = add(row, 'div', 'tier-chips');
    if (!group.length) add(chips, 'small', '', '등록된 엔진 없음');
    for (const engine of group) {
      const state = engine.in_cooldown ? '대기' : engine.available ? '가능' : '미연결';
      const label = [engine.name, engine.model, state].filter(Boolean).join(' · ');
      if (isAuthed() && tier !== '' && engine.available && !engine.in_cooldown) {
        engineBoost(chips, engine, label);
      } else {
        badge(chips, label, engine.in_cooldown ? 'warn' : engine.available ? 'good' : '');
      }
    }
  }
}

function runCard(parent, run) {
  const card = add(parent, 'article', 'card');
  const top = add(card, 'div', 'split');
  const tags = add(top, 'div', 'row');
  add(tags, 'h3', '', run.engine);
  badge(tags, run.tier, 'blue mono');
  badge(tags, run.mode, 'mono');
  for (const label of run.sessionModes || []) badge(tags, label, 'blue mono');
  const last = Math.max(run.startedAt, run.lastActivityAt || 0);
  const idle = data.generatedAt - last;
  const limit = data.watchdog.stallTimeoutSec;
  if (last > 0 && limit > 0 && idle >= limit) stallBadge(tags, idle);
  add(top, 'time').dataset.start = run.startedAt;
  const info = add(card, 'div', 'row');
  badge(info, run.branch, 'mono');
  add(info, 'span', 'mono', [run.model, poolLabel(run.providerPool)].filter(Boolean).join(' · '));
  add(card, 'code', '', run.workdir);
  const ids = add(card, 'div', 'split meta mono');
  add(ids, 'span', '', run.runId);
  add(ids, 'span', '', 'PID ' + run.pid + (run.childPid ? ' / ' + run.childPid : ''));
}
function stallBadge(tags, idle) {
  badge(tags, '공회전 ' + Math.floor(idle / 60) + '분', idle >= data.watchdog.stallTimeoutSec * 2 ? 'bad' : 'warn');
}
function agentCard(parent, tree, agent) {
  const card = add(parent, 'article', 'card' + (agent.stalled || agent.escalated ? ' alert' : ''));
  const tags = add(card, 'div', 'row');
  const state = agent.state || tree.status || 'idle';
  badge(tags, agent.agentType || 'Orca', 'blue');
  badge(tags, state, state === 'working' ? 'good signal' : '');
  badge(tags, agent.toolName, 'mono');
  if (agent.stalled) stallBadge(tags, agent.idleSec);
  if (agent.escalated) badge(tags, '에스컬레이션', 'bad');
  else if (agent.wakeCount > 0) badge(tags, '기상 ' + agent.wakeCount + '/' + data.watchdog.maxWakesPerSession, 'warn');
  wakeButton(tags, agent, state);
  add(card, 'h3', '', agent.title || tree.bot || treeProject(tree));
  if (agent.summary) add(card, 'p', 'note', agent.summary);
  const info = add(card, 'div', 'row');
  add(info, 'small', '', treeProject(tree));
  badge(info, tree.branch, 'mono');
  const pr = tree.linkedPR;
  if (pr && /^https?:\/\//i.test(pr.url || '')) {
    const a = add(info, 'a', 'mono', 'PR #' + pr.number + ' ↗');
    a.href = pr.url;
    a.title = pr.title;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
  }
}
function workers() {
  const target = clear('workers');
  for (const run of data.activeRuns) {
    if (matches(leaf(run.workdir))) runCard(target, run);
  }
  for (const tree of data.orca.worktrees) {
    if (!matches(treeProject(tree))) continue;
    for (const agent of tree.agents.length ? tree.agents : [{}]) agentCard(target, tree, agent);
  }
  byId('workerCount').textContent = target.childElementCount;
  if (!target.childElementCount) {
    empty(target, 'pulse', '가동 중인 워커가 없습니다', '터미널에서 검토를 시작하면 여기에 표시됩니다.',
      'chain-home run --tier fast --mode readonly --workdir . --prompt "..."');
  }
}
function statusTone(state) {
  return ({needs_you:'warn', in_progress:'blue', waiting:'warn', done:'good'})[state] || '';
}
function itemCard(parent, item) {
  const card = add(parent, 'article', 'card');
  const top = add(card, 'div', 'row');
  badge(top, item.status, statusTone(item.status));
  add(top, 'code', '', '#' + item.number);
  add(top, 'h3', '', item.title);
  for (const text of [item.question,item.wait]) if (text) add(card, 'p', 'note', text);
  add(card, 'small', '', item.botName + ' · 배정 ' + item.dispatchCount + '회');
}
function items() {
  const target = clear('items');
  for (const item of data.orca.available ? data.orca.items : []) {
    const linked = data.orca.worktrees.some(t => t.bot === item.botName && matches(treeProject(t)));
    if ((!matches(item.botName) && !linked) || ['done','closed','cancelled','completed'].includes(item.status)) continue;
    itemCard(target, item);
  }
  byId('itemCount').textContent = target.childElementCount;
  const cl = clear('checklistSummary');
  if (data.checklist) badge(cl, '통과 기록 ' + data.checklist.recorded + ' · 오너 확인 ' + data.checklist.attestations);
  if (!target.childElementCount) empty(target, 'flag', '등록된 진행 항목이 없습니다', 'Orca의 열린 항목이 여기에 표시됩니다.');
}

function workspace() {
  if (!data) return;
  workers();
  items();
  ledger();
  tick();
}
function statusLabel() {
  const status = byId('status');
  status.className = 'badge ' + (embedded ? 'blue' : paused ? 'warn' : 'good');
  status.textContent = embedded ? '오프라인 스냅샷 · ' + timestamp(data.generatedAt)
    : paused ? '자동 갱신 정지' : '실시간 · 3초';
}
function display(snapshot) {
  data = snapshot;
  byId('version').textContent = 'v' + data.version;
  byId('updated').textContent = '기준 ' + timestamp(data.generatedAt);
  renderUnlockControl();
  projects();
  quotas();
  renderSessionModes();
  renderOpsControls();
  workspace();
  statusLabel();
}
let snapshotGen = 0, latestAppliedGen = 0;
let controlsLockMinGen = 0;
let pendingOrcaRefresh = false, orcaLoading = null;
function loadOrca() {
  if (embedded) return null;
  if (orcaLoading) {
    pendingOrcaRefresh = true;
    return orcaLoading;
  }
  orcaLoading = fetchSnapshot('orca').finally(() => {
    orcaLoading = null;
    if (pendingOrcaRefresh) {
      pendingOrcaRefresh = false;
      loadOrca();
    }
  });
  return orcaLoading;
}
function load(force = false) {
  if (embedded || (!force && !pendingRefresh && (paused || document.hidden))) return;
  if (force) setRefreshing(true);
  if (loading) {
    if (force) pendingForce = true;
    return loading;
  }
  pendingRefresh = false;
  loading = fetchSnapshot(force).finally(() => {
    loading = null;
    if (pendingForce) {
      pendingForce = false;
      return load(true);
    }
    if (force) setRefreshing(false);
    if (pendingRefresh) return load(false);
  });
  return loading;
}
async function fetchSnapshot(force) {
  const gen = ++snapshotGen, fast = force === 'orca';
  const url = '/api/snapshot' + (fast ? '?refresh=orca' : force ? '?refresh=1' : '');
  try {
    const response = await fetch(url, {cache:'no-store', signal:timeout(fast ? 12000 : 25000)});
    if (!response.ok) throw Error(String(response.status));
    const next = await response.json();
    if (gen < latestAppliedGen) return;
    if (!pendingRefresh) {
      latestAppliedGen = gen;
      if (!fast && gen >= controlsLockMinGen) {
        controlsRefreshLocked = false;
        controlsLockMinGen = 0;
      }
      display(next);
    }
    if (!fast && !noticeUntil && !controlsBusy) showNotice('');
  } catch (err) {
    if (fast) return console.debug('fast orca refresh failed:', err);
    if (!controlsBusy) showNotice('갱신 실패. 로컬 서버 연결을 확인하세요.');
    byId('status').textContent = '연결 확인 필요';
    byId('status').className = 'badge bad';
  }
}
function startDashboard() {
  project.onchange = workspace;
  search.oninput = ledger;
  if (embedded) {
    byId('pause').disabled = byId('refresh').disabled = true;
    display(JSON.parse(embedded.textContent));
  } else {
    const bootstrapNonce = extractBootstrapNonce();
    byId('refresh').onclick = () => load(true);
    byId('pause').onclick = () => {
      paused = !paused;
      byId('pause').textContent = paused ? '자동 갱신 재개' : '일시정지';
      statusLabel();
      if (!paused) load();
    };
    document.addEventListener('visibilitychange', () => load(), listenOpts);
    const pollTimer = setInterval(load, 3000);
    const tickTimer = setInterval(tick, 1000);
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pagehide', event => {
        if (event && event.persisted) return;
        if (pageController) pageController.abort();
        if (typeof clearInterval === 'function') {
          clearInterval(pollTimer);
          clearInterval(tickTimer);
        }
      }, listenOpts);
    }
    if (bootstrapNonce) {
      submitUnlock({method: 'bootstrap', nonce: bootstrapNonce});
    }
    load();
  }
}
