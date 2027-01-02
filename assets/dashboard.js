'use strict';
const byId = id => document.getElementById(id);
const embedded = byId('chain-home-snapshot');
const uiTokenStorageKey = 'chain_home_ui_token';
function readUiTokenStore() {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return '';
    return window.sessionStorage.getItem(uiTokenStorageKey) || '';
  } catch (err) {
    // Restricted browser contexts may disallow sessionStorage access.
    console.debug('sessionStorage unavailable:', err);
    return '';
  }
}
function writeUiTokenStore(token) {
  try {
    if (typeof window === 'undefined' || !window.sessionStorage) return;
    if (token) window.sessionStorage.setItem(uiTokenStorageKey, token);
    else window.sessionStorage.removeItem(uiTokenStorageKey);
  } catch (err) {
    // Restricted browser contexts may disallow sessionStorage writes.
    console.debug('sessionStorage unavailable:', err);
  }
}
let uiToken = document.querySelector('meta[name="chain-home-token"]')?.content || readUiTokenStore();
const postHeaders = action => ({
  'Content-Type': 'application/json',
  'X-Chain-Home-Action': action,
  'X-Chain-Home-Token': uiToken
});
const refreshIcon = byId('refresh').firstElementChild;
const project = byId('project');
const search = byId('search');
const theme = matchMedia('(prefers-color-scheme: dark)');
const poolLabel = name => name === 'anthropic-mythos' ? 'Fable/Mythos' : name;
let pendingForce = false, noticeUntil = 0;
function showNotice(msg, tone = '', seconds = tone === 'ok' ? 3 : 0) {
  const el = byId('notice');
  el.className = tone ? 'wrap ' + tone : 'wrap';
  el.textContent = msg;
  noticeUntil = seconds ? current() + seconds : 0;
}
let data, paused = false, loading = null, filter = '전체';
function readStore(key) {
  try {
    return localStorage.getItem(key);
  } catch (err) {
    console.debug('localStorage unavailable:', err);
    return null;
  }
}
function writeStore(key, val) {
  try {
    localStorage.setItem(key, val);
  } catch (err) {
    console.debug('localStorage unavailable:', err);
  }
}
let choice = readStore('chain-home-theme') || '';
const engineStrip = byId('engineStrip');
engineStrip.open = readStore('chain-home-engines-open') !== 'false';
engineStrip.ontoggle = () => writeStore('chain-home-engines-open', String(engineStrip.open));
const boostDurationKey = 'chain-home-boost-duration';
const savedDuration = Number(readStore(boostDurationKey));
let boostDuration = [7200,14400,28800].includes(savedDuration) ? savedDuration : 14400;
const durationLabel = () => (boostDuration / 3600) + '시간';
const durationButtons = document.querySelectorAll('#boostDuration button');
const boostExtendAll = byId('boostExtendAll');
boostExtendAll.onclick = () => postBoost({action:'extendAll', durationSec:boostDuration});
function syncDuration() {
  for (const b of durationButtons) b.setAttribute('aria-pressed', String(Number(b.dataset.duration) === boostDuration));
  boostExtendAll.textContent = '전체 +' + durationLabel();
  boostExtendAll.title = '활성 부스트 전체 ' + durationLabel() + ' 연장';
}
syncDuration();
const pageController = typeof AbortController !== 'undefined' ? new AbortController() : null;
const listenOpts = pageController ? {signal: pageController.signal} : undefined;
for (const b of durationButtons) {
  b.addEventListener('click', () => {
    boostDuration = Number(b.dataset.duration);
    writeStore(boostDurationKey, String(boostDuration));
    syncDuration();
    if (data) { quotas(); tick(); }
  }, listenOpts);
}
const boosting = new Set();
const togglingModes = new Set();
let pendingRefresh = false;
const isLive = () => !embedded && data && data.mode === 'live';
const isAuthed = () => isLive() && Boolean(uiToken);
const unlockBtn = byId('unlockBtn');
const unlockPanel = byId('unlockPanel');
const unlockForm = byId('unlockForm');
const unlockTokenInput = byId('unlockTokenInput');
const unlockSubmit = byId('unlockSubmit');
const unlockCancel = byId('unlockCancel');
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
    if (typeof history !== 'undefined' && typeof history.replaceState === 'function') {
      history.replaceState(null, '', (location.pathname || '/') + (location.search || ''));
    }
  } catch (err) {
    // Restricted contexts may disallow history.replaceState.
    console.debug('history.replaceState unavailable:', err);
  }
  return match[1];
}
function clearUiAuth() {
  uiToken = '';
  writeUiTokenStore('');
  const meta = document.querySelector('meta[name="chain-home-token"]');
  if (meta) meta.content = '';
  renderedControls = null;
  renderUnlockControl();
  if (data) {
    quotas();
    renderSessionModes();
    renderOpsControls();
    workers();
    tick();
  }
}
function renderUnlockControl() {
  const locked = isLive() && !uiToken;
  if (unlockBtn) {
    unlockBtn.hidden = !locked;
    unlockBtn.disabled = unlocking;
  }
  if (unlockSubmit) unlockSubmit.disabled = unlocking;
  if (!locked && unlockPanel) unlockPanel.hidden = true;
}
async function submitUnlock(payload, opts = {}) {
  if (embedded || (data && data.mode !== 'live') || unlocking) return;
  const fallbackOn501 = Boolean(opts.fallbackOn501);
  unlocking = true;
  renderUnlockControl();
  if (fallbackOn501 && opts.challenge) {
    showNotice('승인 확인 코드: ' + opts.challenge + ' · macOS 승인 창의 코드와 일치할 때만 승인하세요.', 'ok', 50);
  } else if (fallbackOn501) {
    showNotice('macOS 승인 창에서 잠금 해제를 확인해 주세요...', 'pending');
  }
  try {
    const response = await fetch('/api/unlock', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Chain-Home-Action': 'unlock'
      },
      body: JSON.stringify(payload)
    });
    if (response.status === 501 && fallbackOn501) {
      if (unlockPanel) unlockPanel.hidden = false;
      if (unlockTokenInput) unlockTokenInput.focus();
      showNotice('macOS 승인 창을 사용할 수 없습니다. ui.token 값을 입력해 잠금을 해제하세요.', '', 6);
      return;
    }
    if (response.status === 429) {
      showNotice('잠금 해제 대기 중입니다. 잠시 후 다시 시도하세요.', '', 5);
      return;
    }
    if (!response.ok) {
      showNotice(
        payload.method === 'bootstrap'
          ? '부트스트랩 링크가 만료되었거나 이미 사용되었습니다. 제어 잠금 해제 버튼으로 다시 인증하세요.'
          : fallbackOn501
            ? '승인이 취소되었거나 잠금 해제에 실패했습니다.'
            : '토큰이 올바르지 않습니다.',
        '',
        5
      );
      return;
    }
    const result = await response.json();
    if (!result || !result.ok || typeof result.token !== 'string' || !result.token) {
      throw Error('unlock');
    }
    uiToken = result.token;
    writeUiTokenStore(uiToken);
    const meta = document.querySelector('meta[name="chain-home-token"]');
    if (meta) meta.content = uiToken;
    if (unlockTokenInput) unlockTokenInput.value = '';
    if (unlockPanel) unlockPanel.hidden = true;
    renderedControls = null;
    renderUnlockControl();
    showNotice('제어 잠금 해제 완료', 'ok');
    if (data) {
      quotas();
      renderSessionModes();
      renderOpsControls();
      workers();
      tick();
    }
  } catch {
    showNotice('잠금 해제 요청에 실패했습니다. 로컬 서버 연결을 확인하세요.', '', 5);
  } finally {
    unlocking = false;
    renderUnlockControl();
  }
}
if (unlockBtn) {
  unlockBtn.addEventListener('click', () => {
    const challenge = generateUnlockChallenge();
    if (!challenge) {
      showNotice('브라우저 난수 API를 사용할 수 없습니다. 토큰 입력으로 잠금 해제하세요.', '', 6);
      if (unlockPanel) unlockPanel.hidden = false;
      if (unlockTokenInput) unlockTokenInput.focus();
      return;
    }
    submitUnlock({method: 'macos_approval', challenge}, {fallbackOn501: true, challenge});
  }, listenOpts);
}
if (unlockForm) {
  unlockForm.addEventListener('submit', event => {
    event.preventDefault();
    const token = unlockTokenInput ? unlockTokenInput.value.trim() : '';
    if (!token) {
      showNotice('토큰을 입력하세요.', '', 4);
      return;
    }
    submitUnlock({method: 'token', token}, {fallbackOn501: false});
  }, listenOpts);
}
if (unlockCancel) {
  unlockCancel.addEventListener('click', () => {
    if (unlockPanel) unlockPanel.hidden = true;
    if (unlockTokenInput) unlockTokenInput.value = '';
  }, listenOpts);
}
const toggleUltracode = byId('toggleUltracode');
const togglePersistent = byId('togglePersistent');
function renderSessionModes() {
  const modes = (data && data.sessionModes) || {claudeUltracode:false, gptAstraPersistent:false};
  const models = (data && Array.isArray(data.persistentModels) && data.persistentModels.length)
    ? data.persistentModels : ['gpt-6.3-astra'];
  if (togglePersistent) {
    togglePersistent.title = '모드를 영구 저장하고 ~/.codex/config.toml에 자동 동기화합니다. write 세션 자동 감지 모델(' + models.join(', ') + ')에 -c model_reasoning_effort="persistent" 자동 적용';
  }
  const specs = [
    [toggleUltracode, 'claudeUltracode', 'Claude UltraCode', Boolean(modes.claudeUltracode)],
    [togglePersistent, 'gptAstraPersistent', 'GPT Persistent', Boolean(modes.gptAstraPersistent)]
  ];
  for (const [btn, key, label, on] of specs) {
    if (!btn) continue;
    btn.textContent = label + ' · ' + (on ? 'ON' : 'OFF');
    btn.className = on ? 'mode-toggle active' : 'mode-toggle';
    btn.setAttribute('aria-pressed', String(on));
    btn.disabled = !isAuthed() || togglingModes.has(key);
  }
}
async function toggleMode(key) {
  if (!isAuthed() || togglingModes.has(key)) return;
  const modes = data.sessionModes || {claudeUltracode:false, gptAstraPersistent:false};
  const next = !Boolean(modes[key]);
  togglingModes.add(key);
  renderSessionModes();
  try {
    const response = await fetch('/api/modes', {
      method:'POST',
      headers: postHeaders('modes'),
      body:JSON.stringify({[key]: next})
    });
    if (response.status === 403) {
      const err = await response.json().catch(() => null);
      if (err && err.error === 'forbidden') clearUiAuth();
      throw Error('403');
    }
    if (!response.ok) throw Error(String(response.status));
    const payload = await response.json();
    data.sessionModes = payload.sessionModes || {...modes, [key]: next};
    pendingRefresh = true;
    showNotice('세션 모드 적용 완료', 'ok');
    await load(false);
  } catch (err) {
    showNotice('세션 모드 변경 실패. 서버 연결을 확인하세요. (' + err.message + ')');
  } finally {
    togglingModes.delete(key);
    renderSessionModes();
  }
}
if (toggleUltracode) toggleUltracode.addEventListener('click', () => toggleMode('claudeUltracode'), listenOpts);
if (togglePersistent) togglePersistent.addEventListener('click', () => toggleMode('gptAstraPersistent'), listenOpts);

let controlsBusy = false, controlsRefreshLocked = false, renderedControls;
function renderOpsControls() {
  const controls = isAuthed() && data.controls;
  const key = JSON.stringify({controls: controls || null, busy: controlsBusy, locked: controlsRefreshLocked});
  if (key === renderedControls) return;
  renderedControls = key;
  const bar = clear('opsControls');
  bar.hidden = !controls;
  if (!controls) return;
  const header = add(bar, 'div', 'row');
  add(header, 'span', 'mode-title', '운영 설정 제어');
  add(header, 'small', '', controls.supported
    ? 'macOS 확인 창 승인 후 적용 · 보안 정책·보호 경로는 웹 UI 변경 불가'
    : '이 OS에서는 승인 창 미지원으로 읽기 전용');
  const actions = add(bar, 'div', 'ops-actions');
  function controlButton(parent, cls, label, active, extraDisabled, request) {
    const button = add(parent, 'button', cls, label);
    button.type = 'button';
    button.disabled = !controls.supported || controlsBusy || controlsRefreshLocked || !!extraDisabled;
    button.setAttribute('aria-pressed', String(active));
    button.onclick = () => request && postControls(request);
  }
  for (const item of controls.modelControls || []) {
    const group = add(actions, 'div', 'ops-group');
    add(group, 'span', 'mono', item.engine);
    const editable = item.editable !== false;
    if (!editable) badge(group, 'local.toml 편집 불가', 'warn');
    if (item.settingsStatus === 'invalid') {
      badge(group, 'settings.json 손상', 'warn');
    } else if (item.settingsStatus === 'missing_model') {
      badge(group, 'settings.json model 미설정');
    } else if (item.claudeSettingsModel != null && item.claudeSettingsModel !== item.currentModel + '[1m]') {
      badge(group, 'settings.json: ' + item.claudeSettingsModel);
    }
    const syncSettings = item.settingsStatus
      ? (item.settingsStatus === 'ok' || item.settingsStatus === 'missing_model')
      : item.claudeSettingsModel != null;
    const seg = add(group, 'div', 'seg');
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', item.engine);
    for (const preset of item.presets) {
      const active = preset === item.currentModel;
      controlButton(seg, '', preset, active, !editable, active ? null : {
        action:'set_engine_model', engine:item.engine, model:preset,
        syncApiFallback:!!item.hasApiFallback, syncClaudeSettings:syncSettings
      });
    }
  }
  const qp = controls.quotaProbes;
  if (!qp) return;
  const probes = add(actions, 'div', 'row');
  const probeDefs = [
    ['disableClaudeProbe', 'effectiveDisableClaudeProbe', '클로드 사용량 트래킹', false],
    ['disableCodexProbe', 'effectiveDisableCodexProbe', 'Codex 프로브', false],
    ['disableOrcaQuotaProbe', 'effectiveDisableOrcaQuotaProbe', 'Orca 클로드 프로브', !!qp.disableClaudeProbe]
  ];
  for (const [field, effField, label, parentDisabled] of probeDefs) {
    if (qp[field] === undefined) continue;
    const on = !qp[field];
    const effVal = qp[effField];
    const overridden = effVal !== undefined && !parentDisabled && !!effVal !== !!qp[field];
    const suffix = overridden ? (effVal ? ' (환경변수 OFF)' : ' (환경변수 ON)') : '';
    controlButton(probes, on && !parentDisabled ? 'mode-toggle active' : 'mode-toggle',
      label + ' · ' + (on ? 'ON' : 'OFF') + suffix,
      on, parentDisabled, {action:'set_quota_probes', [field]:on});
  }
}
function setControlsBusy(busy) {
  controlsBusy = busy;
  renderedControls = null;
  renderOpsControls();
}
async function postControls(request) {
  if (!isAuthed() || !data.controls?.supported || controlsBusy || controlsRefreshLocked) return;
  setControlsBusy(true);
  showNotice('macOS 승인 창에서 확인해 주세요...', 'pending');
  const failure = '운영 설정 변경에 실패했습니다. 서버 연결을 확인하세요.';
  let gotOk = false;
  try {
    const response = await fetch('/api/controls', {
      method:'POST',
      headers: postHeaders('controls'),
      body:JSON.stringify(request)
    });
    if (response.status !== 200) {
      let partial = false;
      let errCode = '';
      try {
        const err = await response.json();
        errCode = typeof err?.error === 'string' ? err.error : '';
        partial = errCode.includes('partial write');
      } catch (parseErr) {
        console.warn('control error body was not json', parseErr);
      }
      if (response.status === 403 && errCode === 'forbidden') clearUiAuth();
      const errors = {
        403:'승인이 취소되었거나 보안 정책에 의해 차단되었습니다.',
        409:'승인 중 설정 파일이 변경되었습니다. 새로고침 후 다시 확인하세요.',
        415:'JSON 요청 형식이 필요합니다.',
        422:'local.toml 또는 settings.json 형식을 안전하게 수정할 수 없습니다.',
        429:'승인 창이 열려 있거나 대기 중입니다. 승인 후 10초, 거부 후 30초 뒤에 다시 시도하세요.',
        400:'허용되지 않은 운영 설정 요청입니다.',
        501:'이 OS에서는 웹 UI 운영 설정 승인을 지원하지 않습니다.'
      };
      showNotice(partial ? '부분 저장이 발생했습니다. local.toml과 settings.json을 확인하세요.' : (errors[response.status] || failure), '', 5);
      return;
    }
    gotOk = true;
    const res = await response.json();
    if (res.controls) {
      data.controls = res.controls;
      controlsRefreshLocked = false;
      renderedControls = null;
      renderOpsControls();
    } else {
      controlsRefreshLocked = true;
    }
    showNotice(res.summary || '설정이 적용되었습니다.', 'ok', 5);
    pendingRefresh = true;
    await load(true);
  } catch {
    if (gotOk) controlsRefreshLocked = true;
    showNotice(failure, '', 5);
  } finally {
    setControlsBusy(false);
  }
}

const boostClearAll = byId('boostClearAll');
boostClearAll.onclick = () => postBoost({action:'clearAll'});
async function postBoost(request) {
  const key = (request.action === 'clearAll' || request.action === 'extendAll') ? 'all' : request.scope + ':' + request.target;
  if (!isAuthed() || boosting.has('all') || boosting.has(key) || (key === 'all' && boosting.size)) return;
  boosting.add(key);
  quotas();
  tick();
  try {
    const response = await fetch('/api/boost', {
      method:'POST', headers: postHeaders('boost'),
      body:JSON.stringify(request)
    });
    if (response.status === 403) {
      const err = await response.json().catch(() => null);
      if (err && err.error === 'forbidden') clearUiAuth();
      throw Error('403');
    }
    if (!response.ok) throw Error(String(response.status));
    data.boosts = (await response.json()).boosts;
    pendingRefresh = true;
    showNotice('부스트 반영 완료', 'ok');
    await load(false);
  } catch (err) {
    showNotice('부스트 변경 실패. 대상과 서버 연결을 확인하세요. (' + err.message + ')');
  } finally {
    boosting.delete(key);
    quotas();
    tick();
  }
}
function boostButton(parent, cls, label, scope, target, active, blocked = false) {
  const button = add(parent, 'button', cls, label);
  button.type = 'button';
  button.disabled = blocked || boosting.has('all') || boosting.has(scope + ':' + target);
  button.setAttribute('aria-pressed', String(active));
  button.title = target + (active ? ' 부스트 해제' : ' 집중 투입 (+80점, 최대 8슬롯)');
  button.addEventListener('click', () => postBoost(active
    ? {action:'clear', scope, target}
    : {action:'set', scope, target, scoreBonus:80, maxSlots:8, durationSec:boostDuration}));
}
function extendButton(parent, cls, label, scope, target) {
  const button = add(parent, 'button', cls, label);
  button.type = 'button';
  button.disabled = boosting.has('all') || boosting.has(scope + ':' + target);
  button.title = target + ' 부스트 ' + durationLabel() + ' 연장';
  button.addEventListener('click', () => postBoost({action:'extend', scope, target, durationSec:boostDuration}));
}
function boostBadge(parent, boost) {
  const engine = boost.scope === 'engine';
  let text = engine ? boost.target : '부스트';
  if (boost.scoreBonus) text += ' +' + boost.scoreBonus;
  if (boost.maxSlots) text += ' · 슬롯 ' + boost.maxSlots;
  const item = add(parent, 'span', 'badge blue', text);
  item.title = '만료 ' + timestamp(boost.expiresAt);
  add(item, 'span', 'expiry').dataset.reset = boost.expiresAt;
  if (engine && isAuthed()) {
    extendButton(item, 'mini-extend', '+' + durationLabel(), 'engine', boost.target);
    boostButton(item, 'mini-clear', '해제', 'engine', boost.target, true);
  }
}
const quotaWindowKey = 'chain-home-quota-window';
const storedWindow = readStore(quotaWindowKey);
let quotaWindow = ['auto', '5h', 'weekly'].includes(storedWindow) ? storedWindow : 'auto';
const quotaButtons = document.querySelectorAll('#quotaWindow button[data-window]');
function syncQuotaWindow() {
  for (const button of quotaButtons) {
    button.setAttribute('aria-pressed', String(button.dataset.window === quotaWindow));
  }
}
syncQuotaWindow();
for (const button of quotaButtons) {
  button.onclick = () => {
    quotaWindow = button.dataset.window;
    writeStore(quotaWindowKey, quotaWindow);
    syncQuotaWindow();
    if (data) { quotas(); tick(); }
  };
}
function applyTheme() {
  const dark = choice ? choice === 'dark' : theme.matches;
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  byId('theme').setAttribute('aria-pressed', String(dark));
}
theme.addEventListener('change', applyTheme, listenOpts);
byId('theme').onclick = () => {
  choice = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  writeStore('chain-home-theme', choice);
  applyTheme();
};
applyTheme();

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
  add(box, 'code', '', example);
}
function paint(parent, value, tone) {
  const gauge = add(parent, 'div', 'gauge');
  add(gauge, 'div', 'fill ' + tone).style.width = Math.max(0, Math.min(100, value || 0)) + '%';
  return gauge;
}
const current = () => embedded ? data.generatedAt : Math.floor(Date.now() / 1000);
const timestamp = sec => new Date(sec * 1000).toLocaleString('ko-KR', {hour12:false});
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
  const activeBoosts = data.boosts || [];
  const poolBoost = activeBoosts.find(b => b.scope === 'pool' && b.target === pool.pool);
  const enginePool = name => (data.engines.find(e => e.name === name) || {}).provider_pool;
  const engineBoosts = activeBoosts.filter(b => b.scope === 'engine' && (enginePool(b.target) || b.pool) === pool.pool);
  if (poolBoost || engineBoosts.length) card.className += ' boosted';
  const head = add(card, 'div', 'pool-head');
  add(head, 'h3', '', poolLabel(pool.pool)).title = poolLabel(pool.pool);
  if (isAuthed()) {
    if (poolBoost) {
      const actions = add(head, 'div', 'pool-actions');
      extendButton(actions, 'boost-btn extend-btn', '+' + durationLabel(), 'pool', pool.pool);
      boostButton(actions, 'boost-btn clear-btn', '해제', 'pool', pool.pool, true);
    } else boostButton(head, 'boost-btn', '집중 투입', 'pool', pool.pool, false, pool.inCooldown);
  }
  const badges = add(card, 'div', 'pool-badges');
  if (pool.stale) badge(badges, '오래된 조회', 'warn');
  if (pool.inCooldown) badge(badges, '대기 중', 'bad');
  if (known) {
    if (pace.status === 'surplus') badge(badges, '잉여 · 적극 사용', 'blue');
    if (pace.status === 'balanced') badge(badges, '적정 페이스', 'good');
    if (pace.status === 'fast') badge(badges, '소진 빠름', 'warn');
  }
  const barKey = window ? quotaWindow
    : pool.weeklyRemaining != null && pool.fiveHourRemaining != null
      ? (pool.weeklyRemaining <= pool.fiveHourRemaining ? 'weekly' : '5h')
      : pool.fiveHourRemaining != null ? '5h'
      : pool.weeklyRemaining != null ? 'weekly'
      : null;
  const activeSpec = barKey ? quotaWindows[barKey] : null;
  const activeReset = activeSpec ? pool[activeSpec.resetsAt] : null;
  const amount = add(card, 'div', 'row');
  add(amount, 'span', 'amount', percent(value));
  if (value != null || window) add(amount, 'small', '', activeSpec && (window || !pool.inCooldown) ? activeSpec.label + ' 잔여' : '잔여');
  const gauge = paint(card, value, tone);
  const remainingTime = activeSpec && activeReset ? activeReset - current() : 0;
  const usePaceMarker = !window && known && barKey && pace.window === barKey && pace.remainingTimePercent != null;
  const markerValue = usePaceMarker
    ? pace.remainingTimePercent
    : (value != null && activeSpec && (!pool.stale || window) && (!pool.inCooldown || window)
       && remainingTime > 0 && remainingTime <= activeSpec.seconds
       ? remainingTime / activeSpec.seconds * 100
       : null);
  if (markerValue != null) {
    const pct = Math.max(0, Math.min(100, markerValue));
    const marker = add(gauge, 'span', 'marker');
    marker.style.left = pct + '%';
    const markerLabel = activeSpec ? activeSpec.label : period;
    marker.title = '세로선은 ' + markerLabel + ' 기준 남은 시간 비율('
      + percent(pct) + '), 막대는 '
      + markerLabel + ' 남은 사용량입니다.';
    gauge.title = marker.title;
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
  byId('boostControls').hidden = !isAuthed();
  boostExtendAll.hidden = !isAuthed() || !(data.boosts || []).length;
  boostExtendAll.disabled = boosting.size > 0;
  boostClearAll.hidden = !isAuthed() || !(data.boosts || []).length;
  boostClearAll.disabled = boosting.size > 0;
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
        const active = (data.boosts || []).some(b => b.scope === 'engine' && b.target === engine.name);
        if (active) {
          const item = add(chips, 'span', 'engine-item');
          boostButton(item, 'engine-btn boosted', label, 'engine', engine.name, true);
          extendButton(item, 'engine-extend', '+' + durationLabel(), 'engine', engine.name);
        } else boostButton(chips, 'engine-btn', label, 'engine', engine.name, false);
      } else {
        badge(chips, label, engine.in_cooldown ? 'warn' : engine.available ? 'good' : '');
      }
    }
  }
}

const leaf = path => (path || '').split(/[\\/]/).filter(Boolean).pop() || '';
const treeProject = tree => tree.project || leaf(tree.path) || tree.bot;
function projectName(path) {
  const board = data.milestones.find(b => b.workdir === path);
  return board ? board.project : leaf(path);
}
const matches = name => !project.value || project.value === name;
function projects() {
  const names = new Set([
    ...data.milestones.map(b => b.project),
    ...data.activeRuns.map(r => projectName(r.workdir)),
    ...data.recent.map(r => projectName(r.workdir)),
    ...data.orca.worktrees.map(treeProject),
    ...data.orca.items.map(i => i.botName)
  ].filter(Boolean));
  const saved = project.value;
  const options = ['', ...Array.from(names).sort()];
  if (saved && !names.has(saved)) options.push(saved);
  if (JSON.stringify(options) === project.dataset.options) return;
  project.dataset.options = JSON.stringify(options);
  project.replaceChildren();
  for (const name of options) add(project,'option','',name || '전체 프로젝트').value = name;
  project.value = saved;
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
const waking = new Set();
async function wakeAgent(agent, button) {
  const address = agent.address;
  if (!isAuthed() || waking.has(address)) return;
  waking.add(address);
  button.disabled = true;
  button.textContent = '기상 전송 중...';
  showNotice('강제기상(즉시 중단) 요청을 전송 중입니다...', 'ok');
  try {
    const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(15000) : undefined;
    const response = await fetch('/api/wake', {
      method: 'POST', signal,
      headers: postHeaders('wake'),
      body: JSON.stringify({address, interrupt: true})
    });
    if (response.status === 403) {
      const err = await response.json().catch(() => null);
      if (err && err.error === 'forbidden') {
        clearUiAuth();
        showNotice('세션 인증이 만료되었습니다. 상단에서 제어 잠금 해제를 다시 진행하세요.');
        return;
      }
      throw Error('403');
    }
    const result = response.ok ? await response.json() : null;
    if (!response.ok || !result || !result.ok) throw Error('wake');
    waking.delete(address);
    const live = (data?.orca?.worktrees || []).flatMap(tree => tree.agents || [])
      .find(candidate => candidate.address === address);
    if (live) {
      if (result.persisted !== false && typeof result.wakeCount === 'number') {
        live.wakeCount = result.wakeCount;
      }
      live.wakeStage = result.stage || 'interrupt';
    }
    workers();
    let message;
    if (result.interrupted === true) {
      message = '강제기상(즉시 중단) 확인 완료';
    } else if (result.delivery === 'queued') {
      message = '강제기상 전송 완료 · 일반 메일 대기열에 등록됨';
    } else if (result.interrupted === false) {
      message = '즉시 중단되지 않았습니다. 대체 전달 여부는 확인되지 않았습니다.';
    } else {
      message = '강제기상 요청 전송 완료 (중단 확인 응답 없음)';
    }
    if (result.persisted === false) message += ' (주의: 기상 상태 저장 실패)';
    showNotice(message, result.persisted === false ? '' : 'ok', result.interrupted === true ? 4 : 6);
    loadOrca();
  } catch {
    showNotice('기상 요청 실패. Orca 연결과 세션 주소를 확인하세요.');
  } finally {
    if (waking.delete(address)) workers();
  }
}
function workflowBox(parent, wf) {
  const box = add(parent, 'div', 'wf-box');
  const head = add(box, 'div', 'split');
  add(head, 'span', 'mono', wf.name || wf.workflowId || 'Workflow');
  if (wf.description) add(head, 'small', '', wf.description);
  if (Array.isArray(wf.phases) && wf.phases.length) {
    const phases = add(box, 'div', 'wf-phases');
    for (const p of wf.phases) {
      const mark = p.status === 'completed' ? '✓ ' : p.status === 'running' ? '● ' : '○ ';
      const tone = p.status === 'completed' ? 'good' : p.status === 'running' ? 'blue' : '';
      badge(phases, mark + p.title, tone);
    }
  }
  for (const a of wf.agents || []) {
    const row = add(box, 'div', 'wf-agent');
    const tone = a.status === 'running' ? 'blue' : a.status === 'completed' ? 'good' : '';
    add(row, 'span', 'wf-dot ' + tone);
    add(row, 'span', '', a.label || a.agentId);
    if (a.phase) badge(row, a.phase);
    badge(row, a.status, tone);
    if (a.lastTool) add(row, 'code', '', a.lastTool);
    if (a.changedFilesCount > 0) badge(row, '파일 ' + a.changedFilesCount, 'mono');
    if (a.updatedAt > 0) add(row, 'small', '', ageLabel(a.updatedAt));
  }
}
function agentCard(parent, tree, agent) {
  const card = add(parent, 'article', 'card' + (agent.stalled || agent.escalated ? ' alert' : ''));
  const tags = add(card, 'div', 'row');
  const state = agent.state || tree.status || 'idle';
  const wf = agent.workflow;
  badge(tags, agent.agentType || 'Orca', 'blue');
  badge(tags, state, state === 'working' ? 'good signal' : '');
  badge(tags, agent.toolName, 'mono');
  if (wf) {
    const phase = wf.currentPhase || wf.status || 'running';
    const counts = wf.startedAgents ? ' (' + wf.completedAgents + '/' + wf.startedAgents + ')' : '';
    const tone = wf.status === 'running' ? 'blue signal' : wf.status === 'completed' ? 'good' : '';
    badge(tags, 'Workflow · ' + phase + counts, tone);
  }
  if (agent.stalled) stallBadge(tags, agent.idleSec);
  if (agent.escalated) badge(tags, '에스컬레이션', 'bad');
  else if (agent.wakeCount > 0) badge(tags, '기상 ' + agent.wakeCount + '/' + data.watchdog.maxWakesPerSession, 'warn');
  const addr = agent.address || '';
  if (isAuthed() && (state === 'working' || agent.stalled)
      && addr.length >= 8 && addr.length <= 128
      && /^(orca_session_id:|dispatch:|term_)[a-zA-Z0-9_-]+$/.test(addr)) {
    const button = add(tags, 'button', '', waking.has(addr) ? '기상 전송 중...' : '강제기상');
    button.disabled = waking.has(addr);
    button.onclick = () => wakeAgent(agent, button);
  }
  add(card, 'h3', '', agent.title || tree.bot || treeProject(tree));
  if (agent.summary) add(card, 'p', 'note', agent.summary);
  if (wf) workflowBox(card, wf);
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
    if (matches(projectName(run.workdir))) runCard(target, run);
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
function milestone(parent, entry) {
  const card = add(parent, 'article', 'card');
  const head = add(card, 'div', 'split');
  add(head, 'h3', '', entry.title || entry.id);
  add(head, 'span', 'mono', entry.progress + '%');
  paint(card, entry.progress, entry.progress === 100 ? 'good' : 'blue');
  const row = add(card, 'div', 'row');
  badge(row, entry.status, statusTone(entry.status));
  badge(row, entry.branch, 'mono');
  for (const step of entry.steps) badge(row, (step.done ? '✓ ' : '○ ') + step.label, step.done ? 'good' : '');
  if (entry.note) add(card, 'p', 'note', entry.note);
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
  let count = 0;
  for (const board of data.milestones) {
    if (!matches(board.project)) continue;
    const box = add(target, 'div', 'board');
    const title = add(box, 'div', 'split');
    add(title, 'h3', '', board.project);
    add(title, 'small', '', board.updatedAt);
    if (board.summary) add(box, 'p', 'muted', board.summary);
    for (const entry of board.milestones) milestone(box, entry);
    count += board.milestones.length;
  }
  if (data.orca.available) {
    for (const item of data.orca.items) {
      const linked = data.orca.worktrees.some(t => t.bot === item.botName && matches(treeProject(t)));
      if ((!matches(item.botName) && !linked) || ['done','closed','cancelled','completed'].includes(item.status)) continue;
      itemCard(target, item);
      count++;
    }
  }
  const counter = byId('itemCount');
  counter.textContent = count;
  const cl = clear('checklistSummary');
  if (data.checklist) {
    badge(cl, '통과 기록 ' + data.checklist.recorded + ' · 오너 확인 ' + data.checklist.attestations);
  }
  if (!target.childElementCount) {
    empty(target, 'flag', '등록된 진행 항목이 없습니다', '저장소에 .chain-home-milestones.json 파일을 추가하면 진행률을 표시합니다.',
      '{"milestones":[{"title":"릴리스 준비","progress":60}]}');
  }
}

const changed = e => ['CHANGES_DETECTED','UNEXPECTED_CHANGES_IN_READONLY','PROTECTED_PATH_VIOLATION'].includes(e.changeVerdict);
const failed = e => Boolean(e.exitCode) || /blocked|error|failed/i.test(e.event)
  || ['worker_deletion_guard','claude_deletion_detected'].includes(e.event)
  || ['INTERRUPTED','EXCESSIVE_DELETION','PROTECTED_PATH_VIOLATION','UNEXPECTED_CHANGES_IN_READONLY'].includes(e.changeVerdict);
const filters = {'전체': () => true, '변경': changed, '검토': e => e.mode === 'readonly', '오류·중단': failed};
const verdicts = {
  CHANGES_DETECTED:'변경', NO_CHANGES_DETECTED:'무변경', INTERRUPTED:'중단',
  UNEXPECTED_CHANGES_IN_READONLY:'검토 중 변경', PROTECTED_PATH_VIOLATION:'보호 경로 변경',
  EXCESSIVE_DELETION:'과도한 삭제 차단', worker_deletion_guard:'삭제 차단', worker_model_downgrade:'모델 강등',
  claude_deletion_blocked:'클로드 삭제 차단', claude_deletion_detected:'은밀 삭제 감지',
  unreported_deletion_blocked:'미보고 삭제 차단', NOT_GIT_REPO:'저장소 외부', worker_start:'시작'
};
for (const label of Object.keys(filters)) {
  const button = add(byId('filters'), 'button', '', label);
  button.onclick = () => { filter = label; ledger(); };
}
function ledger() {
  if (!data) return;
  const s = data.summary;
  byId('stats').textContent = [
    '전체 완료 ' + s.completedWorkers + '건', '실제 변경 ' + s.changedWorkers + '건',
    '무변경 ' + s.unchangedWorkers + '건', '교차검증 ' + s.readonlyWorkers + '건',
    '차단 ' + s.hookBlocks + '건', '총 소요시간 ' + duration(s.durationSec),
    s.modelDowngrades > 0 && '모델 강등 ' + s.modelDowngrades + '건',
    s.deletionGuards > 0 && '삭제 차단 ' + s.deletionGuards + '건'
  ].filter(Boolean).join(' · ');
  for (const button of byId('filters').children) {
    button.setAttribute('aria-pressed', String(filter === button.textContent));
  }
  const expanded = new Set(Array.from(document.querySelectorAll('#ledger details[open]'), el => el.dataset.key));
  const target = clear('ledger');
  const term = search.value.trim().toLowerCase();
  for (const e of data.recent) {
    if (!matches(projectName(e.workdir)) || !filters[filter](e)) continue;
    if (![e.runId,e.engine,e.branch,e.workdir,...e.changedFiles].join(' ').toLowerCase().includes(term)) continue;
    const details = add(target, 'details');
    details.dataset.key = [e.runId, e.event, e.timestamp].join('/');
    details.open = expanded.has(details.dataset.key);
    const line = add(details, 'summary', 'line');
    add(line, 'small', '', e.timestamp ? timestamp(e.timestamp) : '시각 미확인');
    add(line, 'code', '', e.runId || e.event);
    add(line, 'span', '', e.engine);
    add(line, 'code', '', e.mode);
    const label = e.changeVerdict || e.event;
    badge(add(line, 'div'), verdicts[label] || label, failed(e) ? 'bad' : changed(e) ? 'blue' : '');
    add(line, 'span', '', e.changedFiles.length + '개');
    add(line, 'time', '', duration(e.durationSec));
    const box = add(details, 'div', 'files');
    add(box, 'code', '', [e.branch,e.workdir,label,e.exitCode == null ? '' : 'exit ' + e.exitCode].filter(Boolean).join(' · '));
    for (const path of e.changedFiles) add(box, 'code', '', path);
    if (!e.changedFiles.length) add(box, 'small', '', '기록된 변경 파일 없음');
  }
  if (!target.childElementCount) add(target, 'div', 'empty', data.recent.length ? '조건에 맞는 기록이 없습니다.' : '아직 실행 기록이 없습니다.');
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
let snapshotGen = 0;
let latestAppliedGen = 0;
let pendingOrcaRefresh = false;
let orcaLoading = null;
function loadOrca() {
  if (embedded) return null;
  if (orcaLoading) {
    pendingOrcaRefresh = true;
    return orcaLoading;
  }
  const gen = ++snapshotGen;
  orcaLoading = (async () => {
    try {
      const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(12000) : undefined;
      const response = await fetch('/api/snapshot?refresh=orca',
        signal ? {cache:'no-store', signal} : {cache:'no-store'});
      if (!response.ok) return;
      const next = await response.json();
      if (gen < latestAppliedGen) return;
      if (!pendingRefresh) {
        latestAppliedGen = gen;
        controlsRefreshLocked = false;
        display(next);
      }
    } catch (err) {
      // Keep optimistic state on transient fast refresh failure.
      console.debug('fast orca refresh failed:', err);
    }
  })().finally(() => {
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
  if (force) {
    byId('refresh').disabled = true;
    byId('refresh').textContent = '갱신 중...';
    if (refreshIcon) byId('refresh').prepend(refreshIcon);
  }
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
    if (force) {
      byId('refresh').textContent = '새로고침';
      if (refreshIcon) byId('refresh').prepend(refreshIcon);
      byId('refresh').disabled = false;
    }
    if (pendingRefresh) return load(false);
  });
  return loading;
}
async function fetchSnapshot(force) {
  const gen = ++snapshotGen;
  try {
    const signal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout
      ? AbortSignal.timeout(25000) : undefined;
    const response = await fetch('/api/snapshot' + (force ? '?refresh=1' : ''),
      signal ? {cache:'no-store', signal} : {cache:'no-store'});
    if (!response.ok) throw Error(String(response.status));
    const next = await response.json();
    if (gen < latestAppliedGen) return;
    if (!pendingRefresh) {
      latestAppliedGen = gen;
      controlsRefreshLocked = false;
      display(next);
    }
    if (!noticeUntil && !controlsBusy) { clear('notice'); byId('notice').className = 'wrap'; }
  } catch {
    if (!controlsBusy) showNotice('갱신 실패. 로컬 서버 연결을 확인하세요.');
    byId('status').textContent = '연결 확인 필요';
    byId('status').className = 'badge bad';
  }
}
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
    submitUnlock({method: 'bootstrap', nonce: bootstrapNonce}, {fallbackOn501: false});
  }
  load();
}
