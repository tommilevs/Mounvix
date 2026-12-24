import test from "node:test";
import assert from "node:assert/strict";
import { createGuestUploader } from "./browser.mjs";

const token = "A".repeat(43); // deterministic synthetic fixture, not a credential
function fixture(send, uploadPath) {
  const calls = [];
  const historyCalls = [];
  const location = {
    hash: "#" + token,
    pathname: "/mounvix/drop",
    origin: "https://fixture.invalid",
  };
  const helper = createGuestUploader({
    location,
    history: { replaceState: (...a) => historyCalls.push(a) },
    send: async (...a) => { calls.push(a); return send(...a); },
    uploadPath,
  });
  return { helper, calls, historyCalls };
}
const file = { name: "\u0444\u0430\u0439\u043b.txt", size: 3 };
test("fragment is removed, only same-origin binary upload receives bearer", async () => {
  const f = fixture(async () => ({
    status: 201,
    json: async () => ({ uploaded: true, bytes: 3, durability_confirmed: true }),
  }), "/mounvix/guestdrop/upload");
  assert.deepEqual(f.historyCalls, [[null, "", "/mounvix/drop"]]);
  assert.equal(f.helper.ready(), true);
  assert.deepEqual(await f.helper.upload(file, "\u043f\u0430\u0440\u043e\u043b\u044c"), { status: "uploaded" });
  assert.equal(f.calls.length, 1);
  const [url, options] = f.calls[0];
  assert.equal(url, "https://fixture.invalid/mounvix/guestdrop/upload");
  assert.equal(options.body, file);
  assert.equal(options.credentials, "omit");
  assert.equal(options.mode, "same-origin");
  assert.equal(options.referrerPolicy, "no-referrer");
  assert.equal(options.redirect, "error");
  assert.equal(Buffer.from(options.headers.Authorization.slice(6), "base64").toString("utf8"), token + ":\u043f\u0430\u0440\u043e\u043b\u044c");
  assert.equal(Buffer.from(options.headers["X-Drop-Filename"], "base64url").toString("utf8"), file.name);
  f.helper.forget();
  assert.equal(f.helper.ready(), false);
  assert.deepEqual(await f.helper.upload(file), { status: "refused" });
  assert.equal(f.calls.length, 1);
});
test("external, protocol-relative and query endpoints fail before sending", async () => {
  for (const endpoint of ["https://outside.invalid/guestdrop/upload", "//outside.invalid/guestdrop/upload", "/guestdrop/upload?hidden=x", "/guestdrop/upload#bad"]) {
    const f = fixture(async () => { throw Error("not called"); }, endpoint);
    assert.equal(f.helper.ready(), false);
    assert.deepEqual(await f.helper.upload(file), { status: "refused" });
    assert.equal(f.calls.length, 0);
  }
});
test("uncertain publication and network loss never retry", async () => {
  const f = fixture(async () => ({ status: 202, json: async () => ({ uploaded: true, bytes: 3, durability_confirmed: false }) }));
  assert.deepEqual(await f.helper.upload(file), { status: "published-unconfirmed" });
  assert.equal(f.calls.length, 1);
  const lost = fixture(async () => { throw Error("fixture network error"); });
  assert.deepEqual(await lost.helper.upload(file), { status: "unknown" });
  assert.equal(lost.calls.length, 1);
  const limited = fixture(async () => ({ status: 429 }));
  assert.deepEqual(await limited.helper.upload(file), { status: "limited" });
  assert.equal(limited.calls.length, 1);
});
