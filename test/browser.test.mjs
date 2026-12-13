// Run with `npm test` (builds first). Uses Node's built-in test runner.
import assert from "node:assert/strict";
import { test } from "node:test";
import { CODE_PATH, HANDOFF_PATH, ensurePendingSignIn, handleSignInRoutes, injectSignInBlock, STATUS_PATH } from "../dist/browser.js";

const GOOD_CODE = "asq_" + "ABCD2345".repeat(7).slice(0, 52);
const REQUEST_ID = "3f2b8c1e-1a2b-4c3d-8e9f-0a1b2c3d4e5f";
const future = () => new Date(Date.now() + 4 * 60 * 1000).toISOString();

function fakeReq({ cookie, secure = false } = {}) {
  return { headers: cookie ? { cookie } : {}, secure };
}
function fakeRes() {
  const cookies = [];
  let sent;
  return {
    cookies,
    get sent() { return sent; },
    append(name, value) { if (name === "Set-Cookie") cookies.push(value); },
    getHeader() { return "text/html; charset=utf-8"; },
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    send(body) { sent = body; return this; },
    setHeader() {},
    json(body) { sent = body; return this; },
  };
}
function fakeAssentry() {
  return { startSignIn: async () => ({ requestId: REQUEST_ID, code: GOOD_CODE, expiresAt: future() }) };
}

test("a planted pending cookie with markup in it is ignored, not reused", async () => {
  const evil = encodeURIComponent(`${REQUEST_ID}|"><script>alert(1)</script>|${future()}`);
  const res = fakeRes();
  const pending = await ensurePendingSignIn(fakeReq({ cookie: `assentry_sign_in=${evil}` }), res, fakeAssentry());
  assert.equal(pending.code, GOOD_CODE);
});

test("a well-formed pending sign-in is reused", async () => {
  const value = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  let started = false;
  const assentry = { startSignIn: async () => { started = true; return {}; } };
  const pending = await ensurePendingSignIn(fakeReq({ cookie: `assentry_sign_in=${value}` }), fakeRes(), assentry);
  assert.equal(pending.code, GOOD_CODE);
  assert.equal(started, false);
});

test("over HTTPS the cookies use the __Host- prefix and Secure", async () => {
  const res = fakeRes();
  await ensurePendingSignIn(fakeReq({ secure: true }), res, fakeAssentry());
  assert.match(res.cookies[0], /^__Host-assentry_sign_in=/);
  assert.match(res.cookies[0], /; Secure/);
  // A cookie without the prefix (which another subdomain could set) is ignored over HTTPS.
  const value = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  let started = false;
  const assentry = { startSignIn: async () => { started = true; return { requestId: REQUEST_ID, code: GOOD_CODE, expiresAt: future() }; } };
  await ensurePendingSignIn(fakeReq({ secure: true, cookie: `assentry_sign_in=${value}` }), fakeRes(), assentry);
  assert.equal(started, true);
});

test("the code placed into the page is escaped", () => {
  const res = fakeRes();
  injectSignInBlock(res, `"><img src=x onerror=alert(1)>`);
  res.send("<!doctype html><html><body><p>hi</p></body></html>");
  assert.ok(!res.sent.includes("<img src=x"));
  assert.ok(res.sent.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

test("while the person allows the site, the visitor's pending sign-in is kept for longer", async () => {
  const value = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  const later = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const assentry = { collectSignIn: async () => ({ status: "pending", expiresAt: later, waitingFor: "person" }) };
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${value}` }), path: STATUS_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, assentry, { protectedPaths: [], defaultReturnTo: "/" });
  assert.deepEqual(res.sent, { status: "pending", waitingFor: "person" });
  assert.ok(res.cookies[0].includes(encodeURIComponent(later)));
  assert.match(res.cookies[0], /Max-Age=(59\d|600)/);
});

test("a site the person declined says so", async () => {
  const value = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  const assentry = { collectSignIn: async () => ({ status: "denied", reason: "person_declined" }) };
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${value}` }), path: STATUS_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, assentry, { protectedPaths: [], defaultReturnTo: "/" });
  assert.deepEqual(res.sent, { status: "denied", reason: "declined" });
});

test("the sign-in code is never written into the page body", () => {
  const res = fakeRes();
  injectSignInBlock(res, GOOD_CODE);
  res.send("<!doctype html><html><body><p>a comment someone posted</p></body></html>");
  // The only copy in the page is the meta tag. Nothing an agent reading
  // rendered text can mistake for a code another visitor posted.
  const occurrences = res.sent.split(GOOD_CODE).length - 1;
  assert.equal(occurrences, 1);
  assert.ok(res.sent.includes(`<meta name="assentry-sign-in-code" content="${GOOD_CODE}">`));
});

test("the code route answers from this browser's own cookie", async () => {
  const value = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${value}` }), path: CODE_PATH, query: {} };
  const res = fakeRes();
  const handled = await handleSignInRoutes(req, res, fakeAssentry(), { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(handled, true);
  assert.equal(res.sent.code, GOOD_CODE);
});

test("the code route gives nothing to a browser with no pending sign-in", async () => {
  const req = { ...fakeReq(), path: CODE_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, fakeAssentry(), { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(res.statusCode, 404);
  assert.deepEqual(res.sent, { error: "no_pending_sign_in" });
});

test("the code route does not return another visitor's code", async () => {
  // The attacker's code is real and belongs to the same site, but it is in
  // the attacker's cookie, not this browser's.
  const attackerCode = "asq_" + "ZYXW9876".repeat(7).slice(0, 52);
  const mine = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}`);
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${mine}` }), path: CODE_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, fakeAssentry(), { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(res.sent.code, GOOD_CODE);
  assert.notEqual(res.sent.code, attackerCode);
});

const SECRET = "ash_" + "ABCD2345".repeat(4).slice(0, 26);
const cookieFor = (code = GOOD_CODE, secret) =>
  encodeURIComponent(`${REQUEST_ID}|${code}|${future()}${secret ? `|${secret}` : ""}`);

test("the handoff stores the agent's secret against this browser's own sign-in", async () => {
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${cookieFor()}` }), path: HANDOFF_PATH, query: { s: SECRET } };
  const res = fakeRes();
  await handleSignInRoutes(req, res, fakeAssentry(), { protectedPaths: [], defaultReturnTo: "/" });
  assert.deepEqual(res.sent, { status: "received" });
  assert.ok(decodeURIComponent(res.cookies[0]).includes(SECRET));
});

test("a malformed handoff secret is refused", async () => {
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${cookieFor()}` }), path: HANDOFF_PATH, query: { s: "nope" } };
  const res = fakeRes();
  await handleSignInRoutes(req, res, fakeAssentry(), { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.sent, { status: "rejected" });
});

test("a browser with no handoff sends no secret when collecting", async () => {
  // This is the attacker's browser: it started the sign-in and planted the
  // code, so it holds the request, but the agent handed the secret to the
  // tab it was actually driving.
  let sawSecret = "unset";
  const assentry = {
    collectSignIn: async (_id, secret) => {
      sawSecret = secret;
      return { status: "pending", waitingFor: "handoff" };
    },
  };
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${cookieFor()}` }), path: STATUS_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, assentry, { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(sawSecret, undefined);
  assert.deepEqual(res.sent, { status: "pending", waitingFor: "handoff" });
});

test("a browser that received the handoff presents the secret when collecting", async () => {
  let sawSecret = null;
  const assentry = {
    collectSignIn: async (_id, secret) => {
      sawSecret = secret;
      return { status: "approved", credential: "cred", expiresAt: future() };
    },
  };
  const req = {
    ...fakeReq({ cookie: `assentry_sign_in=${cookieFor(GOOD_CODE, SECRET)}` }),
    path: STATUS_PATH,
    query: {},
  };
  const res = fakeRes();
  await handleSignInRoutes(req, res, assentry, { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(sawSecret, SECRET);
  assert.equal(res.sent.status, "approved");
});

test("a planted secret that is not in Assentry's format never reaches collect", async () => {
  let sawSecret = "unset";
  const assentry = {
    collectSignIn: async (_id, secret) => {
      sawSecret = secret;
      return { status: "pending", waitingFor: "handoff" };
    },
  };
  const raw = encodeURIComponent(`${REQUEST_ID}|${GOOD_CODE}|${future()}|ash_<script>`);
  const req = { ...fakeReq({ cookie: `assentry_sign_in=${raw}` }), path: STATUS_PATH, query: {} };
  const res = fakeRes();
  await handleSignInRoutes(req, res, assentry, { protectedPaths: [], defaultReturnTo: "/" });
  assert.equal(sawSecret, undefined);
});
