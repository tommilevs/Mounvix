"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "guarded-tools.js"), "utf8");

function fixture(kind, fields, response, endpoint = "/mounvix/api/v1/rename/preview", lang = "en") {
  let submit, change;
  const calls = [];
  const status = {textContent: ""};
  const output = {textContent: ""};
  Object.defineProperty(output, "innerHTML", {set() {throw Error("active result rendering");}});
  const link = {hidden: true, href: "", removeAttribute(name) { if (name === "href") this.href = ""; }};
  const button = {disabled: false};
  const form = {
    dataset: {tool: kind, endpoint},
    elements: {namedItem: name => ({value: fields[name] || ""})},
    querySelector(selector) {
      return ({"[data-status]": status, "[data-output]": kind === "preview" ? null : output,
        "[data-preview-link]": kind === "preview" ? link : null})[selector];
    },
    querySelectorAll: () => [button],
    addEventListener(name, fn) { if (name === "submit") submit = fn; }
  };
  const root = {value: 'root "<img', disabled: false, addEventListener(name, fn) { if (name === "change") change = fn; }};
  const page = {dataset: {lang}, querySelectorAll: () => [form]};
  const document = {
    getElementById(id) { return id === "guarded-tools" ? page : root; },
    querySelector() { return {content: "fixture-csrf-token"}; }
  };
  const ctx = {document, window: {location: {origin: "http://example.test"}}, URL, TextEncoder, TextDecoder,
    AbortController, setTimeout, clearTimeout,
    fetch: async (url, opts) => { calls.push({url, opts}); return response(); }};
  vm.runInNewContext(source, ctx);
  return {calls, status, output, link, root, button, change,
    async run() { await submit({preventDefault() {}}); }};
}

const json = raw => () => new Response(raw, {headers: {"Content-Type": "application/json"}});

test("ZIP is manifest only and preview link is inert and same origin", async () => {
  const zip = fixture("zip-manifest", {paths: "docs/a.txt\ndocs/b.txt"}, () => {throw Error("unexpected transfer");});
  await zip.run();
  assert.equal(zip.calls.length, 0);
  assert.deepEqual(JSON.parse(zip.output.textContent), {root: 'root "<img', paths: ["docs/a.txt", "docs/b.txt"]});
  assert.match(zip.status.textContent, /Transfer not started/);
  const preview = fixture("preview", {path: "docs/a & b.txt"}, () => {throw Error("unexpected fetch");}, "/mounvix/api/v1/preview/text");
  await preview.run();
  const url = new URL(preview.link.href);
  assert.equal(url.origin, "http://example.test");
  assert.equal(url.pathname, "/mounvix/api/v1/preview/text");
  assert.equal(url.searchParams.get("root"), 'root "<img');
  assert.equal(url.searchParams.get("path"), "docs/a & b.txt");
  assert.equal(preview.link.hidden, false);
  assert.equal(preview.calls.length, 0);
  preview.change();
  assert.equal(preview.link.hidden, true);
  assert.equal(preview.link.href, "");
});

test("rename sends exact same-origin CSRF JSON and only inert result text", async () => {
  const raw = '{"dry_run":true,"items":[{"source":"<img src=x onerror=alert(1)>.txt","destination":"new-<img src=x onerror=alert(1)>.txt","directory":false,"unchanged":false}]}';
  const f = fixture("rename", {paths: "<img src=x onerror=alert(1)>.txt", operation: "prefix", text: "new-"}, json(raw));
  await f.run();
  assert.equal(f.calls.length, 1);
  const {url, opts} = f.calls[0];
  assert.equal(url, "http://example.test/mounvix/api/v1/rename/preview");
  assert.equal(opts.method, "POST");
  assert.equal(opts.credentials, "same-origin");
  assert.equal(opts.redirect, "error");
  assert.equal(opts.headers["X-CSRF-Token"], "fixture-csrf-token");
  assert.equal(opts.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(opts.body), {root: 'root "<img', paths: ["<img src=x onerror=alert(1)>.txt"], operation: "prefix", text: "new-"});
  assert.equal(f.output.textContent, raw);
  assert.match(f.status.textContent, /No changes were made/);
  assert.equal(f.root.disabled, false);
  assert.equal(f.button.disabled, false);
});

test("partial versus observed empty, exact uint64 and unknown errors", async () => {
  const raw = '{"traversal_complete":false,"partial_reasons":["entry_limit"],"basis":"logical_namespace_bytes_per_path_not_physical","groups":[],"total":{"observed_logical_bytes":18446744073709551615}}';
  const usage = fixture("usage", {subtree: "docs"}, json(raw), "/mounvix/api/v1/usage/map");
  await usage.run();
  assert.match(usage.status.textContent, /Partial \/ unknown/);
  assert.equal(usage.output.textContent, raw);
  const empty = '{"traversal_complete":true,"partial_reasons":[],"items":[]}';
  const search = fixture("search", {subdir: "docs", kind: "file", min_bytes: "10"}, json(empty), "/mounvix/api/v1/search/metadata");
  await search.run();
  assert.match(search.status.textContent, /Observed traversal complete/);
  assert.equal(JSON.parse(search.calls[0].opts.body).min_bytes, 10);
  assert.equal(search.output.textContent, empty);
  const failed = fixture("usage", {subtree: "docs"}, () => new Response("/private/path", {status: 503}));
  await failed.run();
  assert.match(failed.status.textContent, /unknown.*HTTP 503/);
  assert.equal(failed.output.textContent, "");
  assert.doesNotMatch(failed.status.textContent, /private/);
});

test("invalid paths, unsafe JS numbers, cross-origin and oversized bodies are rejected", async () => {
  const noFetch = () => {throw Error("unexpected fetch");};
  const invalidPath = fixture("usage", {subtree: "../docs"}, noFetch);
  await invalidPath.run();
  assert.equal(invalidPath.calls.length, 0);
  const unsafe = fixture("search", {subdir: "docs", min_bytes: "9007199254740992"}, noFetch);
  await unsafe.run();
  assert.equal(unsafe.calls.length, 0);
  const cross = fixture("usage", {subtree: "docs"}, noFetch, "https://evil.test/api");
  await cross.run();
  assert.equal(cross.calls.length, 0);
  const tooLarge = fixture("search", {subdir: "docs", kind: "file"}, json("x".repeat(128 * 1024 + 1)));
  await tooLarge.run();
  assert.match(tooLarge.status.textContent, /unknown/);
  assert.equal(tooLarge.output.textContent, "");
});

test("metadata search reports observed matches and only allowlisted partial reasons", async () => {
  const endpoint = "/mounvix/api/v1/search/metadata";
  const fields = {subdir: "docs", kind: "file"};
  const partial = '{"traversal_complete":false,"partial_reasons":["result_limit","entry_limit","time_limit","unknown_metadata","unsupported_entry","directory_read","<img src=x onerror=alert(1)>"],"items":[{"name":"a.txt"},{"name":"<img src=x>"}]}';
  const f = fixture("search", fields, json(partial), endpoint);
  await f.run();
  assert.match(f.status.textContent, /Partial \/ unknown/);
  assert.match(f.status.textContent, /Observed matches: 2\./);
  for (const reason of ["result limit", "entry limit", "time limit", "metadata unavailable", "unsupported entry", "directory read incomplete", "other or unknown reason"]) {
    assert.ok(f.status.textContent.includes(reason), "missing safe reason " + reason);
  }
  assert.doesNotMatch(f.status.textContent, /<img|onerror/);
  assert.equal(f.output.textContent, partial);
  assert.equal(f.calls.length, 1);
  const empty = '{"traversal_complete":false,"partial_reasons":[],"items":[]}';
  const e = fixture("search", fields, json(empty), endpoint);
  await e.run();
  assert.match(e.status.textContent, /Partial \/ unknown.*Observed matches: 0\..*other or unknown reason/);
  assert.equal(e.output.textContent, empty);
  const complete = '{"traversal_complete":true,"partial_reasons":[],"items":[{"name":"one.txt"}]}';
  const c = fixture("search", fields, json(complete), endpoint);
  await c.run();
  assert.match(c.status.textContent, /Observed traversal complete.*Observed matches: 1\./);
  assert.doesNotMatch(c.status.textContent, /Reasons:/);
  assert.equal(c.output.textContent, complete);
  c.change();
  assert.equal(c.status.textContent, "");
  assert.equal(c.output.textContent, "");
});
test("metadata search reasons are bounded and localized", async () => {
  const endpoint = "/mounvix/api/v1/search/metadata";
  const fields = {subdir: "docs", kind: "file"};
  const oversized = JSON.stringify({traversal_complete:false, partial_reasons:Array(17).fill("result_limit"), items:[]});
  const f = fixture("search", fields, json(oversized), endpoint);
  await f.run();
  assert.match(f.status.textContent, /Reasons: other or unknown reason\./);
  assert.doesNotMatch(f.status.textContent, /Reasons: result limit/);
  assert.equal(f.output.textContent, oversized);
  const raw = '{"traversal_complete":false,"partial_reasons":["entry_limit"],"items":[{"name":"a.txt"}]}';
  const ru = fixture("search", fields, json(raw), endpoint, "ru");
  await ru.run();
  assert.match(ru.status.textContent, /\u041d\u0430\u0431\u043b\u044e\u0434\u0430\u0435\u043c\u044b\u0435 \u0441\u043e\u0432\u043f\u0430\u0434\u0435\u043d\u0438\u044f: 1\./);
  assert.match(ru.status.textContent, /\u043b\u0438\u043c\u0438\u0442 \u0437\u0430\u043f\u0438\u0441\u0435\u0439/);
  assert.equal(ru.output.textContent, raw);
});

test("rename dry-run distinguishes actual proposed changes and explicit no-ops", async () => {
  const fields = {paths:"docs/a.txt\ndocs/hostile.txt", operation:"replace", text:"a", replacement:"x"};
  const report = {dry_run:true, items:[
    {source:"docs/a.txt", destination:"docs/x.txt", directory:false, unchanged:false},
    {source:"docs/hostile.txt", destination:"docs/hostile.txt", directory:false, unchanged:true}
  ]};
  const raw = JSON.stringify(report);
  const f = fixture("rename", fields, json(raw));
  await f.run();
  assert.match(f.status.textContent, /No changes were made.*Selected items: 2.*Proposed changes: 1.*Unchanged: 1/);
  assert.equal(f.output.textContent, raw);
  assert.equal(f.calls.length, 1);
  const noop = JSON.stringify({dry_run:true, items:[{source:"docs",destination:"docs",directory:true,unchanged:true}]});
  const n = fixture("rename", {paths:"docs", operation:"replace", text:"absent", replacement:"x"}, json(noop), "/mounvix/api/v1/rename/preview", "ru");
  await n.run();
  assert.match(n.status.textContent, /Выбрано элементов: 1.*Предлагаемых изменений: 0.*Без изменений: 1/);
  assert.equal(n.output.textContent, noop);
  assert.equal(n.calls.length, 1);
  n.change();
  assert.equal(n.status.textContent, "");
  assert.equal(n.output.textContent, "");
});

test("rename malformed or mismatched dry-run result is unknown, never complete", async () => {
  const a = {source:"docs/a.txt", destination:"docs/x.txt", directory:false, unchanged:false};
  const b = {source:"docs/b.txt", destination:"docs/b.txt", directory:false, unchanged:true};
  const fields = {paths:"docs/a.txt\ndocs/b.txt", operation:"replace", text:"a", replacement:"x"};
  const variants = [
    {dry_run:true,items:[a]},
    {dry_run:true,items:[b,a]},
    {dry_run:true,items:[a,{...b,source:"docs/other.txt"}]},
    {dry_run:true,items:[a,{...b,unchanged:false}]},
    {dry_run:true,items:[{...a,unchanged:true},b]},
    {dry_run:true,items:[a,{...b,directory:"false"}]},
    {dry_run:true,items:[a,{...b,directory:undefined}]},
    {dry_run:true,items:[a,{...b,destination:null}]},
    {dry_run:true,items:[a,{...b,destination:"../outside",unchanged:false}]},
    {dry_run:true,items:[a,{...b,destination:"outside/b.txt",unchanged:false}]},
    {dry_run:true,items:[a,{...b,destination:a.destination,unchanged:false}]},
    {dry_run:true,items:[a,null]},
    {dry_run:true,items:[]},
    {dry_run:false,items:[a,b]}
  ];
  for (const report of variants) {
    const f = fixture("rename", fields, json(JSON.stringify(report)));
    await f.run();
    assert.match(f.status.textContent, /Unavailable or unknown/);
    assert.doesNotMatch(f.status.textContent, /No changes were made|Selected items|Proposed changes|Unchanged/);
    assert.equal(f.output.textContent, "");
    assert.equal(f.calls.length, 1);
  }
  const duplicate = fixture("rename", {paths:"docs/a.txt\ndocs/a.txt",operation:"replace",text:"a",replacement:"x"},
    json(JSON.stringify({dry_run:true,items:[a,a]})));
  await duplicate.run();
  assert.match(duplicate.status.textContent,/Unavailable or unknown/);
  assert.equal(duplicate.output.textContent,"");
});
