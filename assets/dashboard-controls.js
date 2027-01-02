function showNotice(msg, tone = '', seconds = tone === 'ok' ? 3 : 0) {
  const el = byId('notice');
  el.className = tone ? 'wrap ' + tone : 'wrap';
  el.textContent = msg;
  noticeUntil = seconds ? current() + seconds : 0;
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

const unlockBtn = byId('unlockBtn'), unlockPanel = byId('unlockPanel');
const unlockTokenInput = byId('unlockTokenInput');
function renderUnlockControl() {
  const locked = isLive() && !uiToken;
  unlockBtn.hidden = !locked;
  unlockBtn.disabled = byId('unlockSubmit').disabled = unlocking;
  if (!locked) unlockPanel.hidden = true;
}
function promptToken(reason) {
  showNotice(reason + ' ui.token 값을 입력해 잠금을 해제하세요.', '', 6);
  unlockPanel.hidden = false;
  unlockTokenInput.focus();
}
unlockBtn.addEventListener('click', () => {
  const challenge = generateUnlockChallenge();
  if (!challenge) return promptToken('브라우저 난수 API를 사용할 수 없습니다.');
  submitUnlock({method: 'macos_approval', challenge});
}, listenOpts);
byId('unlockForm').addEventListener('submit', event => {
  event.preventDefault();
  const token = unlockTokenInput.value.trim();
  if (!token) return showNotice('토큰을 입력하세요.', '', 4);
  submitUnlock({method: 'token', token});
}, listenOpts);
byId('unlockCancel').addEventListener('click', () => {
  unlockPanel.hidden = true;
  unlockTokenInput.value = '';
}, listenOpts);
function setRefreshing(busy) {
  const button = byId('refresh');
  button.disabled = busy;
  button.textContent = busy ? '갱신 중...' : '새로고침';
  if (refreshIcon) button.prepend(refreshIcon);
}

async function postUpdate(action, request) {
  const response = await post(action, request);
  if (response.status === 403) {
    const err = await response.json().catch(() => null);
    if (err?.error === 'forbidden') clearUiAuth();
  }
  if (!response.ok) throw Error(String(response.status));
  return response.json();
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
    const payload = await postUpdate('modes', {[key]: next});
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
    const response = await post('controls', request);
    if (response.status !== 200) {
      const err = await response.json().catch(() => null);
      const errCode = typeof err?.error === 'string' ? err.error : '';
      const partial = errCode.includes('partial write');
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
    data.boosts = (await postUpdate('boost', request)).boosts;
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

const waking = new Set();
async function wakeAgent(agent, button) {
  const address = agent.address;
  if (!isAuthed() || waking.has(address)) return;
  waking.add(address);
  button.disabled = true;
  button.textContent = '기상 전송 중...';
  showNotice('강제기상(즉시 중단) 요청을 전송 중입니다...', 'ok');
  try {
    const response = await post('wake', {address, interrupt: true}, timeout(15000));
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
    let message = result.interrupted === true ? '강제기상(즉시 중단) 확인 완료'
      : result.delivery === 'queued' ? '강제기상 전송 완료 · 일반 메일 대기열에 등록됨'
      : result.interrupted === false ? '즉시 중단되지 않았습니다. 대체 전달 여부는 확인되지 않았습니다.'
      : '강제기상 요청 전송 완료 (중단 확인 응답 없음)';
    if (result.persisted === false) message += ' (주의: 기상 상태 저장 실패)';
    showNotice(message, result.persisted === false ? '' : 'ok', result.interrupted === true ? 4 : 6);
    loadOrca();
  } catch {
    showNotice('기상 요청 실패. Orca 연결과 세션 주소를 확인하세요.');
  } finally {
    if (waking.delete(address)) workers();
  }
}
function wakeButton(tags, agent, state) {
  const addr = agent.address || '';
  if (isAuthed() && (state === 'working' || agent.stalled)
      && addr.length >= 8 && addr.length <= 128
      && /^(orca_session_id:|dispatch:|term_)[a-zA-Z0-9_-]+$/.test(addr)) {
    const button = add(tags, 'button', '', waking.has(addr) ? '기상 전송 중...' : '강제기상');
    button.disabled = waking.has(addr);
    button.onclick = () => wakeAgent(agent, button);
  }
}
function poolBoosts(card, pool) {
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
  return {poolBoost, engineBoosts};
}
function renderBoostControls() {
  byId('boostControls').hidden = !isAuthed();
  boostExtendAll.hidden = !isAuthed() || !(data.boosts || []).length;
  boostExtendAll.disabled = boosting.size > 0;
  boostClearAll.hidden = !isAuthed() || !(data.boosts || []).length;
  boostClearAll.disabled = boosting.size > 0;
}
function engineBoost(chips, engine, label) {
  const active = (data.boosts || []).some(b => b.scope === 'engine' && b.target === engine.name);
  if (active) {
    const item = add(chips, 'span', 'engine-item');
    boostButton(item, 'engine-btn boosted', label, 'engine', engine.name, true);
    extendButton(item, 'engine-extend', '+' + durationLabel(), 'engine', engine.name);
  } else boostButton(chips, 'engine-btn', label, 'engine', engine.name, false);
}
const leaf = path => (path || '').split(/[\\/]/).filter(Boolean).pop() || '';
const treeProject = tree => tree.project || leaf(tree.path) || tree.bot;
const matches = name => !project.value || project.value === name;
function projects() {
  const names = new Set([
    ...data.activeRuns.map(r => leaf(r.workdir)),
    ...data.recent.map(r => leaf(r.workdir)),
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
    if (!matches(leaf(e.workdir)) || !filters[filter](e)) continue;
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
