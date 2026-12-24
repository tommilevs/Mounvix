"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "guarded-tools.js"), "utf8");

function fixture(kind, fields, response, endpoint = "/mounvix/api/v1/rename/preview") {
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
  const page = {dataset: {lang: "en"}, querySelectorAll: () => [form]};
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
  const raw = '{"dry_run":true,"items":[{"source":"<img src=x onerror=alert(1)>","destination":"x"}]}';
  const f = fixture("rename", {paths: "a.txt", operation: "prefix", text: "new-"}, json(raw));
  await f.run();
  assert.equal(f.calls.length, 1);
  const {url, opts} = f.calls[0];
  assert.equal(url, "http://example.test/mounvix/api/v1/rename/preview");
  assert.equal(opts.method, "POST");
  assert.equal(opts.credentials, "same-origin");
  assert.equal(opts.redirect, "error");
  assert.equal(opts.headers["X-CSRF-Token"], "fixture-csrf-token");
  assert.equal(opts.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(opts.body), {root: 'root "<img', paths: ["a.txt"], operation: "prefix", text: "new-"});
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
