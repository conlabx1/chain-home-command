use super::*;
use chain_home_command::ledger::{process_alive, read_active_runs};
use std::{
    io::{BufRead, BufReader, Read},
    net::TcpStream,
    process::Child,
    thread,
    time::{Duration, Instant},
};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn worker_visible_during_execution_and_removed_on_exit() {
    let f = Sandbox::new();
    let tool = mock(
        &f,
        "actor",
        "for i in 1 2 3 4 5 6 7 8; do test ! -f ../finish || exit 0; sleep 1; done; exit 1",
        "for /L %%i in (1,1,8) do (\r\nif exist ..\\finish exit /b 0\r\nping -n 2 127.0.0.1 >nul\r\n)\r\nexit /b 1",
    );
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[engines.actor]\ncommand={tool:?}\ntier='fast'\nprovider_pool='demo'\n[policy]\nsandbox_mode = \"off\"\n"),
    )
    .unwrap();
    let mut worker = Process(
        f.command()
            .args([
                "run",
                "--engine",
                "actor",
                "--mode",
                "readonly",
                "--model",
                "sample",
                "--workdir",
                ".",
                "--prompt",
                "review",
            ])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let state = f.0.join("state");
    let start = Instant::now();
    let record = loop {
        assert!(start.elapsed() < Duration::from_secs(6));
        assert!(worker.0.try_wait().unwrap().is_none());
        let runs = read_active_runs(&state, &Default::default()).unwrap();
        if let Some(record) = runs.into_iter().find(|row| row.child_pid.is_some()) {
            break record;
        }
        thread::sleep(Duration::from_millis(30));
    };
    assert_eq!(record.pid, worker.0.id());
    assert!(process_alive(record.child_pid.unwrap()));
    assert_eq!(record.model, "sample");
    assert_eq!(record.provider_pool, "demo");
    assert_eq!(record.tier, "fast");
    let data = json_output(f.run(&["ui", "--json"]));
    assert_eq!(data["activeRuns"][0], json!(record));
    fs::write(f.0.join("finish"), "").unwrap();
    assert!(worker.0.wait().unwrap().success());
    assert_eq!(fs::read_dir(state.join("active-runs")).unwrap().count(), 0);
}

#[test]
fn snapshot_displays_pace_and_clears_advice_when_fast_pools_change() {
    let f = Sandbox::new();
    let time = chain_home_command::ledger::now();
    let sessions = f.0.join("codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let limits = json!({"rate_limits":{
        "primary":{"used_percent":40,"window_minutes":300,"resets_at":time+2700},
        "secondary":{"used_percent":40,"window_minutes":10080,"resets_at":time+483840}
    }});
    fs::write(sessions.join("rollout-pace.jsonl"), limits.to_string()).unwrap();
    fs::write(
        f.0.join("codex/models_cache.json"),
        json!({"models":[{"slug":"gpt-6.4-astra","supported_reasoning_levels":[{"effort":"persistent"}]}]}).to_string(),
    )
    .unwrap();
    let data = json_output(f.run(&["ui", "--json"]));
    assert_eq!(data["persistentModels"], json!(["gpt-6.4-astra"]));
    let pool = data["pools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["pool"] == "openai")
        .unwrap();
    assert_eq!(pool["fiveHourResetsAt"], time + 2700);
    assert_eq!(pool["weeklyResetsAt"], time + 483840);
    assert_eq!(pool["pace"]["status"], "fast");
    assert_eq!(pool["pace"]["weeklyProtected"], true);
    assert_eq!(pool["pace"]["routingAdjustment"], -9.0);
    stdout(&f.run(&["ui", "--snapshot", "pace.html"]), 0);
    let html = fs::read_to_string(f.repo().join("pace.html")).unwrap();
    assert!(html.contains(r#"<span id="paceAdvice"></span>"#));
    assert!(!html.contains("innerHTML") && !html.contains("setTimeout("));

    assert!(html.contains("~/.claude/settings.json") && html.contains("~/.codex/config.toml"));
    // Exercise the exported script with a minimal DOM when Node is available.
    match f.isolated("node").args(["-e", DASHBOARD_CHECK]).output() {
        Ok(out) => assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => eprintln!("Node unavailable"),
        Err(err) => panic!("{err}"),
    }
}

const DASHBOARD_CHECK: &str = r#"
const assert = require('node:assert/strict');
const html = require('node:fs').readFileSync('pace.html', 'utf8');
const element = () => ({
  children: [], dataset: {}, style: {}, value: '', disabled: false,
  addEventListener(name, fn) { this["on" + name] = fn; },
  append(child) { this.children.push(child); },
  replaceChildren() { this.children = []; },
  cloneNode: element, removeAttribute() {}, setAttribute() {}
});
const ids = new Map(Array.from(html.matchAll(/ id="([^"]+)"/g), m => [m[1],element()]));
ids.get('chain-home-snapshot').textContent = html.split('type="application/json">')[1].split('</script>')[0];
const document = {documentElement:element(), getElementById:id => ids.get(id),
                  createElement:element, querySelector:() => ({content:""}), querySelectorAll:() => []};
const matchMedia = () => ({addEventListener() {}});
const script = html.split('<script>')[1].split('</script>')[0];
const {data, quotas, runCard, agentCard} = new Function('document', 'matchMedia', script + '\nreturn {data, quotas, runCard, agentCard}')(document, matchMedia);
assert.equal(ids.get('refresh').disabled, true);
assert.equal(ids.get('pause').disabled, true);
const headings = ids.get('pools').children.map(card => card.children[0].children[0].textContent);
assert(headings.includes('Fable/Mythos') && !headings.includes('anthropic-mythos'));
const runs = element();
runCard(runs, {model:'test', providerPool:'anthropic-mythos', sessionModes:['ultracode','persistent']});
assert(runs.children[0].children[1].children.some(e => e.textContent === 'test · Fable/Mythos'));
const runTags = runs.children[0].children[0].children[0].children;
assert(runTags.some(e => e.className === 'badge blue mono' && e.textContent === 'ultracode'));
assert(runTags.some(e => e.className === 'badge blue mono' && e.textContent === 'persistent'));
const agentsHost = element();
agentCard(agentsHost, {project:'demo', branch:'main'}, {
  agentType:'claude', state:'working', title:'Flow',
  workflow:{workflowId:'wf_1', name:'Audit', status:'running', currentPhase:'Test', startedAgents:2, completedAgents:1,
    phases:[{title:'Build', status:'completed'}, {title:'Test', status:'running'}],
    agents:[{agentId:'a1', label:'Runner', phase:'Test', status:'running', lastTool:'Bash', changedFilesCount:2, updatedAt:data.generatedAt - 30}]}
});
const wfTags = agentsHost.children[0].children[0].children;
assert(wfTags.some(e => e.className === 'badge blue signal' && e.textContent === 'Workflow · Test (1/2)'));
assert(agentsHost.children[0].children.some(e => e.className === 'wf-box'));
assert.equal(ids.get('toggleUltracode').disabled, true);
assert.equal(ids.get('togglePersistent').disabled, true);
assert.equal(ids.get('togglePersistent').textContent, 'GPT Persistent · OFF');
assert.equal(ids.get('togglePersistent').title, '모드를 영구 저장하고 ~/.codex/config.toml에 자동 동기화합니다. write 세션 자동 감지 모델(gpt-6.4-astra)에 -c model_reasoning_effort="persistent" 자동 적용');
const advice = ids.get('paceAdvice');
assert.equal(advice.className, 'badge warn');
assert.equal(advice.textContent, '활성 풀 소진 빠름 · 경량 작업은 lite/fast 권장');
const card = ids.get('pools').children[0];
const gauge = card.children.find(e => e.className === 'gauge');
assert.equal(gauge.children.find(e => e.className === 'marker').style.left, '80%');
assert(card.children.some(e => e.title && e.title.includes(' · 주간 ')));
const labels = card.children.flatMap(e => e.children.map(c => c.textContent));
assert(labels.includes('소진 빠름') && labels.includes('페이스 2.00x (주간)'));
assert(labels.includes('여유 -20%p · 주간 보호'));
const other = data.pools.find(p => p.pool === 'anthropic');
other.pace.status = 'balanced';
quotas();
assert.equal(advice.className, '');
assert.equal(advice.textContent, '');
other.inCooldown = true;
data.pools.find(p => p.pool === 'anthropic-mythos').pace.status = 'balanced';
quotas();
assert.equal(advice.className, 'badge warn');
data.pools.find(p => p.pool === 'openai').inCooldown = true;
quotas();
assert.equal(advice.textContent, '');
assert(ids.get('pools').children.every(c => c.children[1].className === 'pool-badges'));
Object.assign(data.pools.find(p => p.pool === 'agy-gemini'), {
  remainingPercent: 43, fiveHourRemaining: 94, weeklyRemaining: 43,
  weeklyResetsAt: data.generatedAt + 60480, stale: false, inCooldown: false,
  pace: {window: '5h', status: 'surplus', remainingTimePercent: 72.5, burnRate: 0.21, slackPercent: 21.8}
});
quotas();
const gemCard = ids.get('pools').children.find(c => c.children[0].children[0].textContent === 'agy-gemini');
assert.equal(gemCard.children.find(e => e.className === 'gauge').children.find(e => e.className === 'marker').style.left, '10%');
data.pools.push(
  {pool:'google', remainingPercent:null, fiveHourRemaining:null, weeklyRemaining:null, inCooldown:false, updatedAt:0, runs5h:0, runs7d:0},
  {pool:'local-llm', remainingPercent:null, fiveHourRemaining:null, weeklyRemaining:null, inCooldown:false, updatedAt:0, runs5h:0, runs7d:0}
);
data.engines.push({name:'local', provider_pool:'local-llm', available:true});
quotas();
const shown = ids.get('pools').children.map(c => c.children[0].children[0].textContent);
assert(!shown.includes('google') && shown.includes('local-llm'));

async function checkLiveRefresh() {
  assert.equal(ids.get('boostControls').hidden, true);
  const extendAll = ids.get('boostExtendAll'), clearAll = ids.get('boostClearAll');
  assert.equal(extendAll.hidden, true);
  ids.delete('chain-home-snapshot');
  document.querySelector = selector => {
    assert.equal(selector, 'meta[name="chain-home-token"]');
    return {content: 'live-token'};
  };
  data.mode = 'live';
  data.engines = [
    {name:'test', tier:'fast', available:true, provider_pool:'agy-gemini'},
    {name:'blocked', tier:'fast', available:true, in_cooldown:true},
    {name:'offline', tier:'fast', available:false},
    {name:'untiered', tier:'', available:true}
  ];
  const durationButton = Object.assign(element(), {dataset:{duration:'7200'}});
  document.querySelectorAll = selector => selector === '#boostDuration button' ? [durationButton] : [];
  const icon = {tag:'svg'};
  const refresh = Object.assign(element(), {
    firstElementChild: icon,
    prepended: [],
    prepend(el) { this.prepended.push(el); }
  });
  ids.set('refresh', refresh);
  ids.set('pause', element());
  const events = {}, intervals = {}, requests = [];
  document.addEventListener = (name, fn) => { events[name] = fn; };
  const every = (fn, ms) => { intervals[ms] = fn; };
  const fetch = (url, opts) => new Promise(resolve => requests.push({url, opts, resolve}));
  const finish = async url => {
    assert.equal(requests.length, 1);
    const request = requests.shift();
    assert.equal(request.url, url);
    if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) assert(request.opts && request.opts.signal);
    request.resolve({ok:true, json:async () => data});
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(ids.get('status').className, 'badge good');
  };
  const regular = '/api/snapshot', forced = regular + '?refresh=1';
  new Function('document', 'matchMedia', 'fetch', 'setInterval', script)(document, matchMedia, fetch, every);
  assert.equal(refresh.disabled, false);
  await finish(regular);
  events.visibilitychange();
  assert.equal(refresh.disabled, false);
  await finish(regular);
  refresh.onclick();
  assert.equal(refresh.disabled, true);
  assert.equal(refresh.textContent, '갱신 중...');
  assert.equal(refresh.prepended.at(-1), icon);
  await finish(forced);
  assert.equal(refresh.disabled, false);
  assert.equal(refresh.textContent, '새로고침');
  assert.equal(refresh.prepended.at(-1), icon);
  intervals[3000]();
  assert.equal(refresh.disabled, false);
  refresh.onclick();
  assert.equal(refresh.disabled, true);
  await finish(regular);
  assert.equal(refresh.disabled, true);
  await finish(forced);
  assert.equal(refresh.disabled, false);
  assert.equal(refresh.textContent, '새로고침');
  assert.equal(requests.length, 0);
  const pool = () => ids.get('pools').children.find(c => c.children[0].children[0].textContent === 'agy-gemini');
  const poolActions = () => pool().children[0].children[1];
  const engineItems = () => ids.get('engines').children
    .flatMap(row => row.children.flatMap(col => col.children || []))
    .filter(e => e.className === 'engine-btn' || e.className === 'engine-item');
  const footerButton = cls => pool().children.find(el => el.className === 'load')
    .children.flatMap(el => el.children).find(el => el.className === cls);
  const post = async (button, expected, next) => {
    assert.equal(button.disabled, false);
    const done = button.onclick();
    button.onclick();
    assert.equal(extendAll.disabled, true);
    assert.equal(clearAll.disabled, true);
    if (expected.action === 'extendAll') {
      assert(poolActions().children.every(b => b.disabled));
      assert.equal(engineItems()[0].disabled, true);
    }
    assert.equal(requests.length, 1);
    const {url,opts,resolve} = requests.shift();
    assert.equal(url, '/api/boost');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.headers['X-Chain-Home-Token'], 'live-token');
    assert.equal(opts.headers['X-Chain-Home-Action'], 'boost');
    assert.equal(opts.headers['Content-Type'], 'application/json');
    assert.deepEqual(JSON.parse(opts.body), expected);
    data.boosts = next;
    resolve({ok:true, json:async () => ({ok:true,boosts:next})});
    await new Promise(resolve => setImmediate(resolve));
    await finish(regular);
    await done;
    assert.equal(extendAll.disabled, false);
    assert.equal(clearAll.disabled, false);
  };
  assert.equal(ids.get('boostControls').hidden, false);
  assert.equal(extendAll.hidden, true);
  assert.equal(clearAll.hidden, true);
  assert.equal(engineItems().length, 1);
  const preset = {action:'set', scoreBonus:80, maxSlots:8, durationSec:14400};
  const p = {scope:'pool',target:'agy-gemini'};
  const e = {scope:'engine',target:'test'};
  const active = (target, seconds) => [{...target, pool:p.target, scoreBonus:80, maxSlots:8, expiresAt:data.generatedAt+seconds}];
  await post(poolActions(), {...preset,...p}, active(p,14400));
  assert(pool().className.includes('boosted'));
  assert.equal(poolActions().className, 'pool-actions');
  assert.deepEqual(poolActions().children.map(b => [b.className,b.textContent]),
    [['boost-btn extend-btn','+4시간'], ['boost-btn clear-btn','해제']]);
  assert.equal(extendAll.hidden, false);
  assert.equal(extendAll.textContent, '전체 +4시간');
  assert.equal(clearAll.hidden, false);
  await post(poolActions().children[0], {action:'extend',...p,durationSec:14400}, active(p,28800));
  durationButton.onclick();
  assert.equal(extendAll.textContent, '전체 +2시간');
  assert.equal(extendAll.title, '활성 부스트 전체 2시간 연장');
  assert.equal(poolActions().children[0].textContent, '+2시간');
  assert.equal(poolActions().children[0].title, 'agy-gemini 부스트 2시간 연장');
  await post(extendAll, {action:'extendAll',durationSec:7200}, active(p,36000));
  await post(poolActions().children[1], {action:'clear',...p}, []);
  assert.equal(extendAll.hidden, true);
  assert.equal(clearAll.hidden, true);
  await post(engineItems()[0], {...preset,...e,durationSec:7200}, active(e,7200));
  const group = engineItems()[0];
  assert.equal(group.className, 'engine-item');
  assert.equal(group.children[0].className, 'engine-btn boosted');
  assert.equal(group.children[1].className, 'engine-extend');
  assert.equal(group.children[1].textContent, '+2시간');
  const extendEngine = {action:'extend',...e,durationSec:7200};
  await post(group.children[1], extendEngine, active(e,14400));
  assert.equal(footerButton('mini-extend').textContent, '+2시간');
  await post(footerButton('mini-extend'), extendEngine, active(e,21600));
  await post(footerButton('mini-clear'), {action:'clear',...e}, []);
  assert.equal(extendAll.hidden, true);
  assert.equal(clearAll.hidden, true);
  await post(engineItems()[0], {...preset,...e,durationSec:7200}, active(e,7200));
  assert.equal(extendAll.hidden, false);
  assert.equal(clearAll.hidden, false);
  await post(clearAll, {action:'clearAll'}, []);
  assert.equal(extendAll.hidden, true);
  assert.equal(clearAll.hidden, true);
  assert.equal(ids.get('toggleUltracode').disabled, false);
  assert.equal(ids.get('togglePersistent').disabled, false);
  const togglePost = async (id, expected, next) => {
    const btn = ids.get(id);
    const done = btn.onclick();
    btn.onclick();
    assert.equal(requests.length, 1);
    const {url,opts,resolve} = requests.shift();
    assert.equal(url, '/api/modes');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.headers['X-Chain-Home-Token'], 'live-token');
    assert.equal(opts.headers['X-Chain-Home-Action'], 'modes');
    assert.equal(opts.headers['Content-Type'], 'application/json');
    assert.deepEqual(JSON.parse(opts.body), expected);
    data.sessionModes = next;
    resolve({ok:true, json:async () => ({ok:true,sessionModes:next})});
    await new Promise(resolve => setImmediate(resolve));
    await finish(regular);
    await done;
  };
  await togglePost('toggleUltracode', {claudeUltracode:true}, {claudeUltracode:true, gptAstraPersistent:false, updatedAt:10});
  assert.equal(ids.get('toggleUltracode').className, 'mode-toggle active');
  assert.equal(ids.get('toggleUltracode').textContent, 'Claude UltraCode · ON');
  await togglePost('togglePersistent', {gptAstraPersistent:true}, {claudeUltracode:true, gptAstraPersistent:true, updatedAt:11});
  assert.equal(ids.get('togglePersistent').className, 'mode-toggle active');
  assert.equal(ids.get('togglePersistent').textContent, 'GPT Persistent · ON');
  assert.equal(ids.get('togglePersistent').title, '모드를 영구 저장하고 ~/.codex/config.toml에 자동 동기화합니다. write 세션 자동 감지 모델(gpt-6.4-astra)에 -c model_reasoning_effort="persistent" 자동 적용');
  await togglePost('toggleUltracode', {claudeUltracode:false}, {claudeUltracode:false, gptAstraPersistent:true, updatedAt:12});
  assert.equal(ids.get('toggleUltracode').className, 'mode-toggle');
  assert.equal(ids.get('toggleUltracode').textContent, 'Claude UltraCode · OFF');
}
checkLiveRefresh().catch(err => { console.error(err); process.exitCode = 1; });
"#;

#[test]
fn snapshot_exports_and_command_guards() {
    let f = Sandbox::new();
    fs::write(
        f.repo().join(".chain-home-milestones.json"),
        json!({"milestones":[{"title":"</script>","steps":[{"done":true},{}]}]}).to_string(),
    )
    .unwrap();
    let json = json_output(f.run(&["dashboard", "--json", "--limit", "0"]));
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["mode"], "snapshot");
    assert!(json["generatedAt"].is_i64());
    assert!(json["summary"]["completedWorkers"].is_u64());
    assert_eq!(json["orca"]["available"], false);
    assert_eq!(json["milestones"][0]["milestones"][0]["progress"], 50);
    for key in ["pools", "engines", "recent", "activeRuns"] {
        assert!(json[key].is_array(), "{key}");
    }
    let out = f.repo().join("out.html");
    stdout(&f.run(&["ui", "--snapshot", "out.html"]), 0);
    let html = fs::read_to_string(&out).unwrap();
    assert!(html.contains(r#"<script id="chain-home-snapshot" type="application/json">"#));
    assert!(html.contains(r"\u003c/script\u003e"));
    assert!(!html.contains("<!-- CHAIN_HOME_SNAPSHOT_JSON -->"));
    assert!(html.contains(r#"<meta name="chain-home-token" content="">"#));
    assert!(!html.contains("__CHAIN_HOME_UI_TOKEN__"));
    let audit = json_output(f.run(&["static-audit", ".", "--json"]));
    assert_eq!(audit["passed"], true);
    stdout(&f.run(&["ui", "--json", "--snapshot", "out.html"]), 2);
    assert_eq!(fs::read_to_string(out).unwrap(), html);
    let error = f.run(&["ui", "--host", "0.0.0.0"]);
    stdout(&error, 2);
    assert!(String::from_utf8_lossy(&error.stderr).contains("only binds to loopback"));
}

fn orca_command(f: &Sandbox, path: &Path) -> Command {
    let mut cmd = f.command();
    cmd.env_remove("CHAIN_HOME_DISABLE_ORCA_PROBE")
        .env("ORCA_CLI_COMMAND", path)
        .env("ORCA_SESSION", "fixture")
        .env("OPENAI_API_KEY", "not-for-orca")
        .args(["ui", "--json"]);
    cmd
}

#[test]
fn ui_no_orca_skips_worktree_and_quota_queries_even_on_refresh() {
    let f = Sandbox::new();
    let result = json!({"result":{"rateLimits":{"claude":{
        "status":"ok","session":{"usedPercent":12}
    }}}});
    let binary = mock(
        &f,
        "orca-ui",
        &format!("echo call >> calls\ntest \"$1\" = account\necho '{result}'"),
        &format!("echo call >> calls\r\nif not \"%~1\"==\"account\" exit /b 1\r\necho {result}"),
    );
    let off = json_output(
        orca_command(&f, &binary)
            .args(["--no-orca", "--refresh"])
            .output()
            .unwrap(),
    );
    assert_eq!(off["orca"]["available"], false);
    assert!(!f.repo().join("calls").exists());
    let on = json_output(orca_command(&f, &binary).output().unwrap());
    assert!(on["pools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["pool"] == "anthropic" && p["source"] == "orca-claude"));
}

#[test]
fn orca_worktrees_and_items_with_explicit_binary() {
    let f = Sandbox::new();
    let trees = json!({"result":{"worktrees":[{
        "workspaceKind":"git","repo":"demo-repo","bot":"desk","branch":"refs/heads/main",
        "linkedPR":{"url":"https://example.test/42","number":42,"title":"review"},
        "agents":[{"agentType":"codex","state":"working","taskTitle":"Check",
            "toolName":"cargo","stateStartedAt":1699999000000i64,"updatedAt":1700000000000i64,"prompt":"one  two"}]
    }]}});
    let items = json!({"result":{"botName":"desk","items":[{
        "number":8,"title":"ship","status":"needs_you","wait":{"note":"review"},
        "question":{"prompt":"Ready?"},"links":[{"kind":"dispatch"},{"kind":"other"}]
    }]}});
    let unix = format!(
        r#"test "$ORCA_SESSION" = fixture
if printenv OPENAI_API_KEY; then exit 1; fi
case "$*" in
  "worktree ps --since 24h --limit 40 --json") echo '{trees}' ;;
  "bot item list --bot desk --limit 15 --json") echo '{items}' ;;
  *) exit 1 ;;
esac"#
    );
    let windows = format!(
        r#"if not "%ORCA_SESSION%"=="fixture" exit /b 1
if defined OPENAI_API_KEY exit /b 1
if "%1"=="worktree" echo {trees}
if "%2"=="item" echo {items}"#
    );
    let binary = mock(&f, "orca-test", &unix, &windows);
    let data = json_output(orca_command(&f, &binary).output().unwrap());
    let orca = &data["orca"];
    assert_eq!(orca["available"], true);
    let tree = &orca["worktrees"][0];
    assert_eq!(tree["project"], "demo-repo");
    assert_eq!(tree["branch"], "main");
    assert_eq!(tree["linkedPR"]["number"], 42);
    assert_eq!(tree["agents"][0]["summary"], "one two");
    assert_eq!(tree["agents"][0]["startedAt"], 1699999000);
    assert_eq!(tree["agents"][0]["updatedAt"], 1700000000);
    let item = &orca["items"][0];
    assert_eq!(item["botName"], "desk");
    assert_eq!(item["dispatchCount"], 1);
    assert_eq!(item["wait"], "review");
    assert_eq!(item["question"], "Ready?");
    let off = json_output(orca_command(&f, &binary).arg("--no-orca").output().unwrap());
    assert_eq!(off["orca"]["available"], false);
}

#[test]
fn ui_json_includes_claude_workflow_progress_and_avoids_false_stall() {
    let f = Sandbox::new();
    let now_ts = chain_home_command::ledger::now();
    let wt_path = f.repo().to_string_lossy().into_owned();
    let slug: String = wt_path
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let wf_dir =
        f.0.join("claude/projects")
            .join(slug)
            .join("sess-cli/subagents/workflows/wf_cli");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("journal.jsonl"),
        format!(
            "{}\n{}\n",
            json!({"type":"launched","name":"CLI Flow","timestamp": now_ts - 900}),
            json!({"type":"started","agentId":"w1","label":"Analyze","phase":"Review","timestamp": now_ts - 15})
        ),
    )
    .unwrap();
    let trees = json!({"result":{"worktrees":[{
        "workspaceKind":"git","repo":"demo-repo","path":wt_path,
        "agents":[{"agentType":"claude","state":"working","address":"orca_session_id:wf1","updatedAt":now_ts - 1200}]
    }]}});
    let unix = format!(
        r#"case "$*" in
  "worktree ps --since 24h --limit 40 --json") echo '{trees}' ;;
  *) exit 1 ;;
esac"#
    );
    let windows = format!(r#"if "%1"=="worktree" echo {trees}"#);
    let binary = mock(&f, "orca-wf", &unix, &windows);
    let data = json_output(orca_command(&f, &binary).output().unwrap());
    let agent = &data["orca"]["worktrees"][0]["agents"][0];
    assert_eq!(agent["stalled"], false);
    assert_eq!(agent["workflow"]["workflowId"], "wf_cli");
    assert_eq!(agent["workflow"]["name"], "CLI Flow");
    assert_eq!(agent["workflow"]["status"], "running");
    assert_eq!(agent["workflow"]["runningAgents"], 1);
    assert_eq!(data["watchdog"]["stalledSessions"], 0);
}

#[cfg(unix)]
#[test]
fn bot_discovery_deduplicates_skips_paused_and_caps_queries() {
    let f = Sandbox::new();
    let script = r#"case "$*" in
  "worktree ps --since 24h --limit 40 --json")
    echo '{"result":{"worktrees":[]}}' ;;
  "bot list --json")
    echo '{"result":{"bots":[{"name":"skip","paused":true},{"name":"a"},{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"},{"name":"e"},{"name":"f"},{"name":"g"}]}}' ;;
  "bot item list --bot "*)
    echo "$5" >> calls
    echo '{"result":{"items":[]}}' ;;
  *) exit 1 ;;
esac"#;
    let tool = shell_tool(f.0.join("bots"), script);
    let data = json_output(orca_command(&f, &tool).output().unwrap());
    assert_eq!(data["orca"]["available"], true);
    let calls = fs::read_to_string(f.repo().join("calls")).unwrap();
    assert_eq!(calls, "a\nb\nc\nd\ne\nf\n");
}

#[test]
fn both_global_and_repository_protections_apply_to_boards() {
    let f = Sandbox::new();
    let private = f.0.join("private");
    fs::create_dir(&private).unwrap();
    for dir in [f.repo(), private.clone()] {
        fs::write(dir.join(".chain-home-milestones.json"), "{}").unwrap();
    }
    fs::write(
        f.0.join("settings/config.toml"),
        format!("[registered_projects.other]\npaths=[{private:?}]\n[[protected_paths]]\npath={private:?}"),
    )
    .unwrap();
    let first = json_output(f.run(&["ui", "--json"]));
    assert_eq!(first["milestones"].as_array().unwrap().len(), 1);
    fs::write(
        f.repo().join(".chain-home.toml"),
        "[[protected_paths]]\npath='.chain-home-milestones.json'",
    )
    .unwrap();
    let second = json_output(f.run(&["ui", "--json"]));
    assert_eq!(second["milestones"], json!([]));
}

#[test]
fn unavailable_or_slow_orca_does_not_prevent_export() {
    let f = Sandbox::new();
    let unavailable = |path: &Path| {
        let json = json_output(orca_command(&f, path).output().unwrap());
        assert_eq!(json["orca"]["available"], false);
        assert_eq!(json["orca"]["items"], json!([]));
    };
    unavailable(&f.0.join("missing"));
    unavailable(&mock(&f, "fail", "exit 7", "exit /b 7"));
    unavailable(&mock(&f, "invalid", "echo bad", "echo bad"));
    let slow = mock(&f, "slow", "sleep 20", "ping -n 21 127.0.0.1 >nul");
    let start = Instant::now();
    unavailable(&slow);
    assert!(start.elapsed() < Duration::from_secs(12));
}

fn request(addr: &str, method: &str, path: &str, host: &str) -> (String, String) {
    exchange(
        addr,
        &format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    )
}

fn exchange(addr: &str, wire: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(wire.as_bytes()).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
    (headers.into(), body.into())
}

#[test]
fn live_server_routes_security_headers_and_shutdown() {
    let f = Sandbox::new();
    let mut server = Process(
        f.command()
            .args(["ui", "--host", "127.0.0.1", "--port", "0", "--no-orca"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().strip_prefix("Chain Home UI: http://").unwrap();
    assert!(addr.starts_with("127.0.0.1:"));
    let (headers, html) = request(addr, "GET", "/", addr);
    assert!(headers.starts_with("HTTP/1.1 200 OK"));
    for header in [
        "Content-Security-Policy: default-src 'none'",
        "frame-ancestors 'none'",
        "X-Content-Type-Options: nosniff",
        "Cache-Control: no-store",
    ] {
        assert!(headers.contains(header));
    }
    assert!(html.contains("Chain Home Control"));
    let unauth_token = html
        .split_once(r#"<meta name="chain-home-token" content=""#)
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert_eq!(unauth_token, "");
    assert!(!html.contains("__CHAIN_HOME_UI_TOKEN__"));

    #[cfg(unix)]
    let bootstrap_path = f.0.join("state/run/ui.token");
    #[cfg(not(unix))]
    let bootstrap_path = f.0.join("state/ui.token");
    let bootstrap = fs::read_to_string(&bootstrap_path).unwrap();
    let bootstrap = bootstrap.trim();
    assert_eq!(bootstrap.len(), 64);

    for bad_bootstrap in ["deadbeef", bootstrap] {
        let (query_headers, query_html) =
            request(addr, "GET", &format!("/?bootstrap={bad_bootstrap}"), addr);
        assert!(
            query_headers.starts_with("HTTP/1.1 200 OK"),
            "{query_headers}"
        );
        assert!(!query_headers.to_ascii_lowercase().contains("set-cookie:"));
        assert!(query_html.contains(r#"<meta name="chain-home-token" content="">"#));

        let boot_body = json!({"method":"bootstrap","nonce":bad_bootstrap}).to_string();
        let boot_wire = format!(
            "POST /api/unlock HTTP/1.1\r\nHost: {addr}\r\nX-Chain-Home-Action: unlock\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{boot_body}",
            boot_body.len()
        );
        let (boot_headers, _) = exchange(addr, &boot_wire);
        assert!(boot_headers.starts_with("HTTP/1.1 403"), "{boot_headers}");
        assert!(!boot_headers.to_ascii_lowercase().contains("set-cookie:"));
    }

    let missing_challenge = r#"{"method":"macos_approval"}"#;
    let missing_wire = format!(
        "POST /api/unlock HTTP/1.1\r\nHost: {addr}\r\nX-Chain-Home-Action: unlock\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{missing_challenge}",
        missing_challenge.len()
    );
    let (missing_headers, _) = exchange(addr, &missing_wire);
    assert!(
        missing_headers.starts_with("HTTP/1.1 400"),
        "{missing_headers}"
    );

    let unlock_body = json!({"method":"token","token":bootstrap}).to_string();
    let unlock_wire = format!(
        "POST /api/unlock HTTP/1.1\r\nHost: {addr}\r\nX-Chain-Home-Action: unlock\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{unlock_body}",
        unlock_body.len()
    );
    let (unlock_headers, unlock_resp) = exchange(addr, &unlock_wire);
    assert!(
        unlock_headers.starts_with("HTTP/1.1 200 OK"),
        "{unlock_headers}"
    );
    let unlock_json: Value = serde_json::from_str(&unlock_resp).unwrap();
    assert_eq!(unlock_json["ok"], true);
    let token = unlock_json["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    let cookie = unlock_headers
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap()
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with("chain_home_session="));

    let (auth_headers, auth_html) = exchange(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\n\r\n"),
    );
    assert!(auth_headers.starts_with("HTTP/1.1 200 OK"));
    let home_meta_token = auth_html
        .split_once(r#"<meta name="chain-home-token" content=""#)
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert_eq!(home_meta_token, "");
    assert!(!auth_html.contains(&token));
    assert!(!auth_html.contains("__CHAIN_HOME_UI_TOKEN__"));
    let payload = r#"{"action":"clearAll"}"#;
    for (auth, expected) in [
        (String::new(), 403),
        ("X-Chain-Home-Token: wrong\r\n".into(), 403),
        (format!("X-Chain-Home-Token: {token}\r\n"), 403),
        (format!("Cookie: {cookie}\r\n"), 403),
        (
            format!("Cookie: {cookie}\r\nX-Chain-Home-Token: {token}\r\n"),
            200,
        ),
    ] {
        let wire = format!(
            "POST /api/boost HTTP/1.1\r\nHost: {addr}\r\nX-Chain-Home-Action: boost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let (headers, body) = exchange(addr, &wire);
        assert!(headers.starts_with(&format!("HTTP/1.1 {expected} ")));
        assert!(headers.contains("application/json"));
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["ok"],
            expected == 200
        );
    }
    let (headers, body) = request(addr, "GET", "/api/snapshot", addr);
    assert!(headers.contains("application/json"));
    assert!(!body.contains(&token));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["mode"],
        "live"
    );
    assert_eq!(request(addr, "GET", "/health", addr).1, r#"{"ok":true}"#);
    assert!(request(addr, "HEAD", "/", addr).1.is_empty());
    for (method, path, host, status) in [
        ("GET", "/api/snapshot", "evil.example", "403"),
        ("POST", "/api/snapshot", addr, "405"),
        ("GET", "/other", addr, "404"),
    ] {
        let (headers, _) = request(addr, method, path, host);
        assert!(headers.starts_with(&format!("HTTP/1.1 {status}")));
    }
    #[cfg(unix)]
    {
        assert!(Command::new("/bin/kill")
            .args(["-INT", &server.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        let start = Instant::now();
        while server.0.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(3));
            thread::sleep(Duration::from_millis(20));
        }
        assert!(server.0.wait().unwrap().success());
    }
}
