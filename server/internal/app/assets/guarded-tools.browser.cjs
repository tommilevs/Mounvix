"use strict";
// Explicit opt-in local integration runner; no package installation or
// normal Chrome profile. The companion Go test is the only server.
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const net = require("node:net");
const {spawn, spawnSync} = require("node:child_process");
const assert = require("node:assert/strict");

const coordination = process.argv[2];
const chromePath = process.argv[3];
const useRelay = process.argv.includes("--wsl-relay");
const viewportOnly = process.argv.includes("--viewport-only");
const adminViewportOnly = process.argv.includes("--admin-viewport-only");
if (!coordination || !chromePath || process.env.MOUNVIX_BROWSER_FIXTURE !== "1") {
  console.error("Explicit isolated fixture environment and paths required.");
  process.exit(2);
}
const ready = path.join(coordination, "ready");
const result = path.join(coordination, "result");
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
let child, profile, proxy, cdp, relay;
const relayChildren = new Set();
const relaySockets = new Set();
let attemptedPageExternal = 0, blockedProxy = 0;
const requests = [];
const responseTypes = new Map();
const networkFailures = [];

async function until(fn, deadline, label) {
  while (Date.now() < deadline) {
    try {const value = await fn(); if (value) return value;} catch (_) { /* bounded navigation retry */ }
    await delay(100);
  }
  throw Error("deadline: " + label);
}
async function fetchLocal(url) {
  return fetch(url, {redirect:"error", signal:AbortSignal.timeout(3000)});
}
class CDP {
  constructor(socket) {
    this.socket = socket;
    this.serial = 0;
    this.pending = new Map();
    this.listeners = new Map();
    socket.addEventListener("message", ev => {
      const m = JSON.parse(String(ev.data));
      if (m.id) {
        const p = this.pending.get(m.id);
        if (!p) return;
        this.pending.delete(m.id);
        clearTimeout(p.timer);
        if (m.error) p.reject(Error("CDP rejected command")); else p.resolve(m.result);
      } else {
        for (const listener of this.listeners.get(m.method) || []) {
          try {listener(m.params);} catch (_) { /* subsequent assertion fails closed */ }
        }
      }
    });
    socket.addEventListener("close", () => {
      for (const p of this.pending.values()) {clearTimeout(p.timer);p.reject(Error("CDP closed"));}
      this.pending.clear();
    });
  }
  send(method, params = {}, timeout = 4000) {
    return new Promise((resolve,reject) => {
      const id = ++this.serial;
      const timer = setTimeout(() => {this.pending.delete(id);reject(Error("CDP timeout: "+method));},timeout);
      this.pending.set(id,{resolve,reject,timer});
      try {this.socket.send(JSON.stringify({id,method,params}));}
      catch(e) {clearTimeout(timer);this.pending.delete(id);reject(e);}
    });
  }
  on(event, handler) {
    const list = this.listeners.get(event) || [];list.push(handler);this.listeners.set(event,list);
  }
  async evaluate(expression) {
    const result = await this.send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true});
    if (result.exceptionDetails) throw Error("isolated browser evaluation failed");
    return result.result.value;
  }
}
async function startRelay(linuxOrigin) {
  const linuxPort = new URL(linuxOrigin).port;
  if (!/^\d+$/.test(linuxPort)) throw Error("invalid Linux fixture port");
  const script = path.join(__dirname, "guarded-tools-relay.py");
  const drive = /^([A-Za-z]):[\\/](.+)$/.exec(script);
  if (!drive) throw Error("relay requires an explicit Windows workspace path");
  const linuxScript = "/mnt/" + drive[1].toLowerCase() + "/" + drive[2].replace(/\\/g, "/");
  relay = net.createServer({allowHalfOpen:true}, socket => {
    if (socket.remoteAddress !== "127.0.0.1" || relayChildren.size >= 8) {socket.destroy();return;}
    relaySockets.add(socket);
    const bridge = spawn("wsl.exe",["--","timeout","25s","python3","-u",linuxScript,linuxPort],
      {stdio:["pipe","pipe","ignore"],windowsHide:true});
    relayChildren.add(bridge);
    socket.setTimeout(18000,()=>socket.destroy());
    socket.on("error",()=>socket.destroy());
    bridge.stdin.on("error",()=>socket.destroy());
    bridge.stdout.on("error",()=>socket.destroy());
    bridge.on("error",()=>{socket.destroy();relayChildren.delete(bridge);});
    bridge.on("close",()=>{relayChildren.delete(bridge);socket.end();});
    socket.on("close",()=>{relaySockets.delete(socket);bridge.stdin.end();});
    socket.pipe(bridge.stdin);
    bridge.stdout.pipe(socket);
  });
  await new Promise((resolve,reject)=>{relay.once("error",reject);relay.listen(0,"127.0.0.1",resolve);});
  return "http://127.0.0.1:"+relay.address().port;
}
async function cleanup() {
  if (cdp) {
    try {await cdp.send("Browser.close",{},1500);} catch (_) {}
    try {cdp.socket.close();} catch (_) {}
  }
  if (child) {
    await until(() => child.exitCode !== null || child.signalCode !== null,Date.now()+3000,"chrome shutdown").catch(() => {});
    if (child.exitCode === null && child.signalCode === null) {
      // The exact process tree was spawned by this fixture with a unique
      // disposable profile. Never use an image-name-wide process kill.
      spawnSync("taskkill",["/PID",String(child.pid),"/T","/F"],{timeout:5000,stdio:"ignore"});
      await until(() => child.exitCode !== null || child.signalCode !== null,Date.now()+3000,"fixture tree cleanup");
    }
  }
  if (relay) {
    for (const socket of relaySockets) socket.destroy();
    await new Promise(resolve=>relay.close(resolve));
    await until(()=>relayChildren.size===0,Date.now()+26000,"bounded relay child cleanup");
  }
  if (proxy) {
    proxy.closeAllConnections();
    await new Promise(resolve => proxy.close(resolve));
  }
  if (profile) fs.rmSync(profile,{recursive:true,force:true,maxRetries:4,retryDelay:200});
}

async function main() {
  const linuxOrigin = await until(() => fs.readFileSync(ready,"utf8").trim(),Date.now()+65000,"loopback fixture ready");
  assert.match(linuxOrigin,/^http:\/\/127\.0\.0\.1:\d+$/);
  const origin = useRelay ? await startRelay(linuxOrigin) : linuxOrigin;
  let health;
  try {health=await fetchLocal(origin+"/mounvix/health");}
  catch (_) {throw Error(useRelay?"Disposable loopback relay health unavailable; no browser launched":"Windows localhost forwarding to WSL fixture unavailable; no browser launched");}
  if (!health.ok) throw Error("WSL loopback fixture health unavailable; no browser launched");
  await health.arrayBuffer();
  console.log(useRelay?"LOOPBACK_RELAY_HEALTH_OK":"DIRECT_LOOPBACK_HEALTH_OK");
  const probe=Buffer.alloc(4096);
  for(let i=0;i<probe.length;i++)probe[i]=i%256;
  const echo=await fetch(origin+"/mounvix/__fixture/relay-proof",{method:"POST",headers:{"Content-Type":"application/octet-stream","Connection":"close"},body:probe,redirect:"error",signal:AbortSignal.timeout(6000)});
  if(!echo.ok||!Buffer.from(await echo.arrayBuffer()).equals(probe))throw Error("loopback binary byte proof failed; no browser launched");
  console.log("LOOPBACK_BINARY_ROUNDTRIP_4096_OK");


  // Local deny-only proxy, no forwarding. All non-loopback HTTP/CONNECT
  // traffic is rejected locally; host resolver and background flags are
  // additional defense. CDP also blocks non-fixture page requests.
  proxy = http.createServer((req,res) => {blockedProxy++;res.writeHead(403);res.end();});
  proxy.on("connect",(_req,socket) => {blockedProxy++;socket.destroy();});
  await new Promise((resolve,reject) => {proxy.once("error",reject);proxy.listen(0,"127.0.0.1",resolve);});
  const proxyPort = proxy.address().port;
  profile = fs.mkdtempSync(path.join(os.tmpdir(),"mounvix-isolated-browser-"));
  child = spawn(chromePath,[
    "--headless=new","--user-data-dir="+profile,"--remote-debugging-address=127.0.0.1",
    "--remote-debugging-port=0","--disable-extensions","--no-first-run","--no-default-browser-check",
    "--disable-background-networking","--disable-component-update","--disable-sync","--disable-default-apps",
    "--disable-domain-reliability","--disable-client-side-phishing-detection","--safebrowsing-disable-auto-update",
    "--disable-crash-reporter","--disable-breakpad","--metrics-recording-only","--disable-quic","--disable-gpu",
    "--disable-features=OptimizationHints,MediaRouter,AutofillServerCommunication,Translate",
    "--proxy-server=http://127.0.0.1:"+proxyPort,"--proxy-bypass-list=127.0.0.1;localhost",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1","about:blank"
  ],{stdio:"ignore",windowsHide:true});
  child.on("error",()=>{});
  const port = await until(() => {
    const value=fs.readFileSync(path.join(profile,"DevToolsActivePort"),"utf8").split(/\r?\n/)[0];
    return /^\d+$/.test(value) && value;
  },Date.now()+12000,"disposable CDP port");
  const targets=await (await fetchLocal("http://127.0.0.1:"+port+"/json/list")).json();
  const target=targets.find(t=>t.type==="page"&&t.url==="about:blank");
  if (!target || !target.webSocketDebuggerUrl || !target.webSocketDebuggerUrl.startsWith("ws://127.0.0.1:")) throw Error("isolated CDP target not found");
  const socket=new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(Error("CDP open timeout")),5000);
    socket.addEventListener("open",()=>{clearTimeout(timer);resolve();},{once:true});
    socket.addEventListener("error",()=>{clearTimeout(timer);reject(Error("CDP connection failed"));},{once:true});
  });
  cdp=new CDP(socket);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");
  cdp.on("Fetch.requestPaused",p=>{
    let url;
    try{url=new URL(p.request.url);}catch(_){}
    if (url && url.origin===origin) {
      const headers=Object.keys(p.request.headers||{});
      requests.push({path:url.pathname,method:p.request.method,csrf:headers.some(k=>k.toLowerCase()==="x-csrf-token")});
      cdp.send("Fetch.continueRequest",{requestId:p.requestId}).catch(()=>{});
    } else {
      attemptedPageExternal++;
      cdp.send("Fetch.failRequest",{requestId:p.requestId,errorReason:"BlockedByClient"}).catch(()=>{});
    }
  });
  cdp.on("Network.responseReceived",p=>{
    if (p.response.url.startsWith(origin+"/")) responseTypes.set(new URL(p.response.url).pathname,p.response.mimeType);
  });
  cdp.on("Network.loadingFailed",p=>{
    if(networkFailures.length<8)networkFailures.push(String(p.errorText).slice(0,128));
  });
  await cdp.send("Fetch.enable",{patterns:[{urlPattern:"*"}]});
  const deadline=Date.now()+40000;
  const waitEval=(expr,label)=>until(()=>cdp.evaluate(expr),Math.min(deadline,Date.now()+8000),label);
  const nav = await cdp.send("Page.navigate",{url:origin+"/mounvix/login"});
  if (nav.errorText) throw Error("login navigation: "+String(nav.errorText).slice(0,128));
  await waitEval('!!document.querySelector("input[name=username]")',"login form");
  // Synthetic test user/password declared only by the Go fixture.
  const syntheticUser = adminViewportOnly ? "admin" : "zip-reader";
  const syntheticPassword = adminViewportOnly ? "mounvix-test-admin-password" : "fixture-only-password";
  await cdp.evaluate('(()=>{const u=document.querySelector("input[name=username]");u.value='+JSON.stringify(syntheticUser)+';document.querySelector("input[name=password]").value='+JSON.stringify(syntheticPassword)+';u.form.requestSubmit();return true})()').catch(()=>{});
  await waitEval('location.pathname==="/mounvix/" && !!document.querySelector("meta[name=mounvix-csrf]")',"actual browser login");
  if(adminViewportOnly) {
    await cdp.send("Page.navigate",{url:origin+"/mounvix/stats"});
    await waitEval('location.pathname==="/mounvix/stats" && document.readyState==="complete" && !!document.querySelector("h1")',"stats panel");
    for(const width of [320,390]) {
      await cdp.send("Emulation.setDeviceMetricsOverride",{width,height:844,deviceScaleFactor:1,mobile:true});
      const layout=await cdp.evaluate('(()=>{const main=document.getElementById("main-content");const tables=[...main.querySelectorAll(".table-wrap")];const charts=[...main.querySelectorAll(".telemetry-chart svg")];return {width:innerWidth,scroll:document.documentElement.scrollWidth,mainWidth:main.clientWidth,mainScroll:main.scrollWidth,tables:tables.length,charts:charts.length,contained:tables.concat(charts).every(x=>x.getBoundingClientRect().right<=innerWidth+1&&x.getBoundingClientRect().left>=0)}})()');
      assert.equal(layout.width,width);
      console.log("VIEWPORT_STATS_OBSERVED "+JSON.stringify(layout));
      assert.ok(layout.scroll<=width+1&&layout.mainScroll<=layout.mainWidth+1&&layout.contained&&layout.tables>0&&layout.charts>0,"stats horizontal containment");
      console.log("VIEWPORT_STATS_PASS width="+width+" tables="+layout.tables+" charts="+layout.charts+" documentScroll="+layout.scroll);
    }
    console.log("VIEWPORT_ADMIN_PASS focused stats only");
    console.log("BLOCKED_NON_FIXTURE_PAGE_REQUESTS="+attemptedPageExternal+" DENY_ONLY_PROXY_REQUESTS="+blockedProxy);
    return;
  }
  await cdp.send("Page.navigate",{url:origin+"/mounvix/file-tools"});
  await waitEval('!!document.getElementById("guarded-tools") && document.readyState==="complete"',"tools panel");
  const roots=await cdp.evaluate('Array.from(document.querySelectorAll("#tool-root option"),x=>x.value)');
  assert.deepEqual(roots,["share"]);
  assert.equal(await cdp.evaluate('!!document.querySelector("meta[name=mounvix-csrf]")'),true);
  if(viewportOnly) {
    for(const width of [320,390]) {
      await cdp.send("Emulation.setDeviceMetricsOverride",{width,height:844,deviceScaleFactor:1,mobile:true});
      const layout=await cdp.evaluate('(()=>{const main=document.getElementById("main-content");const page=document.getElementById("guarded-tools");const pre=page.querySelector("pre[data-output]");const raw=JSON.stringify({name:"x".repeat(4096),bytes:"18446744073709551615"});pre.textContent=raw;pre.focus();const controls=[...page.querySelectorAll("input,select,textarea")];return {width:innerWidth,scroll:document.documentElement.scrollWidth,mainScroll:main.scrollWidth,mainWidth:main.clientWidth,controls:controls.length,labeled:controls.every(x=>x.labels&&x.labels.length>0),contained:controls.every(x=>x.getBoundingClientRect().right<=innerWidth+1&&x.getBoundingClientRect().left>=0),focus:document.activeElement===pre,outputWidth:pre.clientWidth,outputScroll:pre.scrollWidth,outputHeight:pre.clientHeight,outputMax:getComputedStyle(pre).maxHeight,exact:pre.textContent===raw,buttons:[...page.querySelectorAll("button")].every(x=>x.getBoundingClientRect().height>=42)}})()');
      assert.equal(layout.width,width);
      assert.ok(layout.scroll<=width+1&&layout.mainScroll<=layout.mainWidth+1,"tools horizontal overflow");
      assert.ok(layout.controls>0&&layout.labeled&&layout.contained&&layout.buttons,"controls not labeled/contained/touch-sized");
      assert.ok(layout.focus&&layout.exact&&layout.outputScroll<=layout.outputWidth+1&&layout.outputHeight<=384,"output focus/wrapping/height failed");
      console.log("VIEWPORT_TOOLS_PASS width="+width+" controls="+layout.controls+" documentScroll="+layout.scroll+" outputHeight="+layout.outputHeight);
    }
    console.log("VIEWPORT_PASS focused narrow layout only; no full workflow repeat");
    console.log("BLOCKED_NON_FIXTURE_PAGE_REQUESTS="+attemptedPageExternal+" DENY_ONLY_PROXY_REQUESTS="+blockedProxy);
    return;
  }
  const missing=await cdp.evaluate('fetch("/mounvix/api/v1/rename/preview",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({root:"share",paths:["docs/a.txt"],operation:"prefix",text:"x"})}).then(r=>r.status)');
  assert.equal(missing,403);
  const submit=async(kind,fields)=>{
    const selector=JSON.stringify('[data-tool="'+kind+'"]');
    await cdp.evaluate('(()=>{const f=document.querySelector('+selector+');const fields='+JSON.stringify(fields)+';for(const [k,v] of Object.entries(fields))f.elements.namedItem(k).value=v;f.requestSubmit();return true})()');
    return await waitEval('(()=>{const f=document.querySelector('+selector+');const out=f.querySelector("[data-output]");return out&&out.textContent ? {raw:out.textContent,status:f.querySelector("[data-status]").textContent}:null})()',kind+" result");
  };
  const manifest=await submit("zip-manifest",{paths:"docs/a.txt\ndocs/hostile.txt"});
  assert.match(manifest.status,/Transfer not started/);
  assert.deepEqual(JSON.parse(manifest.raw),{root:"share",paths:["docs/a.txt","docs/hostile.txt"]});
  assert.equal(requests.filter(r=>r.path==="/mounvix/api/v1/archive/zip").length,0);
  const rename=await submit("rename",{paths:"docs/a.txt\ndocs/hostile.txt",operation:"replace",text:"a.txt",replacement:"preview-a.txt"});
  assert.match(rename.status,/No changes were made.*Selected items: 2.*Proposed changes: 1.*Unchanged: 1/);
  assert.deepEqual(JSON.parse(rename.raw).items,[
    {source:"docs/a.txt",destination:"docs/preview-a.txt",directory:false,unchanged:false},
    {source:"docs/hostile.txt",destination:"docs/hostile.txt",directory:false,unchanged:true}
  ]);
  assert.equal(requests.filter(r=>r.path==="/mounvix/api/v1/rename/preview"&&r.method==="POST"&&r.csrf).length,1);
  console.log("BROWSER_RENAME_MIXED_PASS observed selected=2 proposed=1 unchanged=1");
  const usage=await submit("usage",{subtree:"docs"});
  assert.match(usage.status,/Partial \/ unknown/);
  assert.equal(JSON.parse(usage.raw).traversal_complete,false);
  const search=await submit("search",{subdir:"docs",kind:"file",extension:"txt"});
  const found=JSON.parse(search.raw);
  assert.match(search.status,/Partial \/ unknown/);
  assert.match(search.status,/Observed matches: 2\./);
  assert.match(search.status,/metadata unavailable/);
  assert.equal(found.traversal_complete,false);
  assert.ok(found.items.some(i=>i.name==="hostile.txt"));
  assert.ok(!found.items.some(i=>i.name==="partial-link.txt"));
  for (const endpoint of ["/rename/preview","/usage/map","/search/metadata"]) {
    assert.ok(requests.some(r=>r.path==="/mounvix/api/v1"+endpoint&&r.method==="POST"&&r.csrf));
  }
  await cdp.evaluate('(()=>{const f=document.querySelector("[data-tool=preview]");f.elements.namedItem("path").value="docs/hostile.txt";f.requestSubmit();return true})()');
  const link=await waitEval('(()=>{const a=document.querySelector("[data-preview-link]");return a&&!a.hidden?{href:a.href,rel:a.rel}:null})()',"preview link");
  const previewURL=new URL(link.href);
  assert.equal(previewURL.origin,origin);
  assert.equal(previewURL.pathname,"/mounvix/api/v1/preview/text");
  assert.equal(previewURL.searchParams.get("path"),"docs/hostile.txt");
  assert.match(link.rel,/noopener/);
  await cdp.send("Page.navigate",{url:link.href});
  await waitEval('document.body&&document.body.innerText.includes("<script>window.mounvixFixtureExecuted=true</script>")',"inert plain-text content");
  assert.equal(await cdp.evaluate('typeof window.mounvixFixtureExecuted==="undefined" && document.scripts.length===0'),true);
  assert.equal(responseTypes.get("/mounvix/api/v1/preview/text"),"text/plain");
  console.log("BROWSER_PASS actual login, root ACL, CSRF, ZIP manifest, dry-run, partial usage/search, inert text");
  console.log("BLOCKED_NON_FIXTURE_PAGE_REQUESTS="+attemptedPageExternal+" DENY_ONLY_PROXY_REQUESTS="+blockedProxy);
}

(async()=>{
  let passed=false;
  try {await main();passed=true;}
  catch(e) {
    console.error("BROWSER_FAIL "+e.message);
    console.error("FIXTURE_PAGE_REQUESTS="+requests.length+" BLOCKED_NON_FIXTURE="+attemptedPageExternal+" PROXY_DENIALS="+blockedProxy);
    if(networkFailures.length)console.error("NETWORK_FAILURES="+networkFailures.join(","));
  }
  finally {
    try {await cleanup();} catch(e) {passed=false;console.error("CLEANUP_FAIL "+e.message);}
    try {fs.writeFileSync(result,passed?"PASS\n":"FAIL\n",{flag:"wx"});}catch(_){passed=false;}
    process.exitCode=passed?0:1;
  }
})();
