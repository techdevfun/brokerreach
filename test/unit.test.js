import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { analyze, exitCode } from "../dist/analyze.js";
import { hunt, parseLog } from "../dist/hunt.js";
import { parseExport } from "../dist/realm.js";
import { scanJson, scanSarif, scanSummary, scanText } from "../dist/report.js";
import { classifyVersion } from "../dist/version.js";

const realm = (over = {}) => ({
  realm: "r",
  enabled: true,
  identityProviders: [
    { alias: "corp", providerId: "oidc", enabled: true, config: {} },
  ],
  users: [{ username: "alice", enabled: true }],
  ...over,
});
const verdictOf = (doc, version) =>
  analyze(parseExport(doc, "test.json"), classifyVersion(version)).verdict;

// --- version classification ---
test("upstream 26.8.2 is vulnerable, 26.8.3 patched", () => {
  assert.equal(classifyVersion("26.8.2").state, "vulnerable");
  assert.equal(classifyVersion("26.8.3").state, "patched");
  assert.equal(classifyVersion("keycloak 26.8.4").state, "patched");
});
test("backport lines 26.6.10 and 26.4.19 are patched, earlier vulnerable", () => {
  assert.equal(classifyVersion("26.6.9").state, "vulnerable");
  assert.equal(classifyVersion("26.6.10").state, "patched");
  assert.equal(classifyVersion("26.4.18").state, "vulnerable");
  assert.equal(
    classifyVersion("Red Hat build of Keycloak 26.4.19").state,
    "patched",
  );
});
test("RH SSO 7.6.14 vulnerable, 7.6.15 patched", () => {
  assert.equal(classifyVersion("RH SSO 7.6.14").state, "vulnerable");
  assert.equal(classifyVersion("7.6.15").state, "patched");
  assert.equal(classifyVersion("7.6.15").product, "rh-sso");
});
test("missing or unparseable version is unknown, never safe", () => {
  assert.equal(classifyVersion(undefined).state, "unknown");
  assert.equal(classifyVersion("").state, "unknown");
  assert.equal(classifyVersion("latest").state, "unknown");
});
test("version lines with no named fix are unknown", () => {
  assert.equal(classifyVersion("25.0.6").state, "unknown");
  assert.equal(classifyVersion("26.7.1").state, "unknown");
});
test("newer upstream lines carry the fix", () => {
  assert.equal(classifyVersion("26.9.0").state, "patched");
  assert.equal(classifyVersion("27.1.0").state, "patched");
});

// --- verdict logic ---
test("broker on + unpatched = EXPOSED", () => {
  assert.equal(verdictOf(realm(), "26.8.2"), "EXPOSED");
});
test("broker on + unknown version = REVIEW", () => {
  assert.equal(verdictOf(realm(), undefined), "REVIEW");
  assert.equal(verdictOf(realm(), "25.0.6"), "REVIEW");
});
test("broker on + patched = CONTAINED", () => {
  assert.equal(verdictOf(realm(), "26.8.3"), "CONTAINED");
});
test("broker off + patched = CONTAINED", () => {
  assert.equal(
    verdictOf(realm({ identityProviders: [] }), "26.8.3"),
    "CONTAINED",
  );
});
test("broker off + unpatched = REVIEW (one toggle from open)", () => {
  assert.equal(verdictOf(realm({ identityProviders: [] }), "26.8.2"), "REVIEW");
});
test("disabled IdP does not count as broker on", () => {
  const doc = realm({
    identityProviders: [{ alias: "g", providerId: "google", enabled: false }],
  });
  assert.equal(verdictOf(doc, "26.8.3"), "CONTAINED");
});
test("partial export without identityProviders = REVIEW", () => {
  const doc = realm();
  delete doc.identityProviders;
  const result = analyze(parseExport(doc, "t"), classifyVersion("26.8.3"));
  assert.equal(result.verdict, "REVIEW");
  assert.equal(result.realms[0].brokerEnabled, null);
});
test("missing users keeps EXPOSED and flags uncountable reach", () => {
  const doc = realm();
  delete doc.users;
  const result = analyze(parseExport(doc, "t"), classifyVersion("26.8.2"));
  assert.equal(result.verdict, "EXPOSED");
  assert.ok(result.findings.some((f) => f.id === "USERS_NOT_EXPORTED"));
});
test("multiple realms take the worst verdict", () => {
  const docs = [
    realm({ realm: "a", identityProviders: [] }),
    realm({ realm: "b" }),
  ];
  assert.equal(verdictOf(docs, "26.8.2"), "EXPOSED");
  assert.equal(verdictOf({ realms: docs }, "26.8.3"), "CONTAINED");
});
test("users-only export is REVIEW with unknown brokering", () => {
  assert.equal(verdictOf({ users: [{ username: "x" }] }, "26.8.3"), "REVIEW");
});
test("open registration with broker is an amplifier finding", () => {
  const result = analyze(
    parseExport(realm({ registrationAllowed: true }), "t"),
    classifyVersion("26.8.2"),
  );
  assert.ok(result.findings.some((f) => f.id === "BROKER_OPEN_REGISTRATION"));
});

// --- admin reachability ---
test("realm-management realm-admin is reachable admin", () => {
  const doc = realm({
    users: [
      {
        username: "root",
        clientRoles: { "realm-management": ["realm-admin"] },
      },
    ],
  });
  const r = analyze(parseExport(doc, "t"), classifyVersion("26.8.2")).realms[0];
  assert.deepEqual(
    r.reachableAdmins.map((u) => u.username),
    ["root"],
  );
});
test("admin through group and composite role is detected", () => {
  const doc = realm({
    roles: {
      realm: [
        {
          name: "ops",
          composite: true,
          composites: { client: { "realm-management": ["manage-realm"] } },
        },
      ],
    },
    groups: [{ name: "platform", path: "/platform", realmRoles: ["ops"] }],
    users: [{ username: "bob", groups: ["/platform"] }],
  });
  const r = analyze(parseExport(doc, "t"), classifyVersion("26.8.2")).realms[0];
  assert.equal(r.reachableAdmins.length, 1);
  assert.match(r.reachableAdmins[0].adminVia.join(" "), /via group/);
});
test("master realm admin role counts; view-only roles do not", () => {
  const doc = realm({
    users: [
      { username: "a", realmRoles: ["admin"] },
      {
        username: "b",
        clientRoles: { "realm-management": ["view-users", "query-groups"] },
      },
    ],
  });
  const r = analyze(parseExport(doc, "t"), classifyVersion("26.8.2")).realms[0];
  assert.deepEqual(
    r.reachableAdmins.map((u) => u.username),
    ["a"],
  );
});
test("disabled admin is not reachable", () => {
  const doc = realm({
    users: [{ username: "off", enabled: false, realmRoles: ["admin"] }],
  });
  const r = analyze(parseExport(doc, "t"), classifyVersion("26.8.2")).realms[0];
  assert.equal(r.reachableUsers.length, 0);
  assert.equal(r.reachableAdmins.length, 0);
});
test("composite role cycles do not hang", () => {
  const doc = realm({
    roles: {
      realm: [
        { name: "x", composite: true, composites: { realm: ["y"] } },
        { name: "y", composite: true, composites: { realm: ["x"] } },
      ],
    },
    users: [{ username: "c", realmRoles: ["x"] }],
  });
  assert.equal(verdictOf(doc, "26.8.2"), "EXPOSED");
});

// --- secret redaction ---
test("secret values never appear in any report format", () => {
  const doc = realm({
    identityProviders: [
      {
        alias: "corp",
        providerId: "oidc",
        enabled: true,
        config: { clientSecret: "DO-NOT-PRINT-THIS-VALUE" },
      },
    ],
    clients: [{ clientId: "web", secret: "ALSO-NOT-THIS-ONE" }],
  });
  const result = analyze(parseExport(doc, "t"), classifyVersion("26.8.2"));
  for (const out of [
    scanText(result),
    scanJson(result),
    scanSummary(result),
    scanSarif(result),
  ]) {
    assert.ok(!out.includes("DO-NOT-PRINT-THIS-VALUE"));
    assert.ok(!out.includes("ALSO-NOT-THIS-ONE"));
  }
  assert.ok(result.findings.some((f) => f.id === "SECRET_IN_EXPORT"));
});
test("masked and placeholder secrets are not flagged", () => {
  const doc = realm({
    identityProviders: [
      {
        alias: "corp",
        providerId: "oidc",
        enabled: true,
        config: { clientSecret: "**********" },
      },
    ],
    clients: [{ clientId: "web", secret: "${vault.web}" }],
  });
  const result = analyze(parseExport(doc, "t"), classifyVersion("26.8.3"));
  assert.ok(!result.findings.some((f) => f.id === "SECRET_IN_EXPORT"));
});

// --- exit codes ---
test("exit codes follow verdict and fail-on gate", () => {
  assert.equal(exitCode("CONTAINED", "review"), 0);
  assert.equal(exitCode("EXPOSED", "review"), 1);
  assert.equal(exitCode("REVIEW", "review"), 2);
  assert.equal(exitCode("REVIEW", "exposed"), 0);
  assert.equal(exitCode("EXPOSED", "never"), 0);
});

// --- hunt ---
const exposed = () =>
  parseExport(
    JSON.parse(
      readFileSync(
        new URL("../examples/exposed-realm.json", import.meta.url),
        "utf8",
      ),
    ),
    "ex",
  );
test("hunt flags admin login via broker in the example log", () => {
  const events = parseLog(
    readFileSync(new URL("../examples/events.jsonl", import.meta.url), "utf8"),
  );
  const findings = hunt(events, exposed());
  assert.ok(
    findings.some(
      (f) => f.id === "ADMIN_LOGIN_VIA_BROKER" && f.username === "bob",
    ),
  );
  assert.ok(findings.some((f) => f.id === "BROKER_LOGIN_THEN_ADMIN_OP"));
});
test("hunt flags session user switch", () => {
  const events = parseLog(
    JSON.stringify([
      {
        type: "LOGIN",
        realmId: "r",
        username: "alice",
        sessionId: "s1",
        details: { identity_provider: "corp" },
      },
      {
        type: "LOGIN",
        realmId: "r",
        username: "root",
        sessionId: "s1",
        details: {},
      },
    ]),
  );
  assert.ok(hunt(events).some((f) => f.id === "SESSION_USER_SWITCH"));
});
test("hunt is quiet on ordinary local logins", () => {
  const events = parseLog(
    JSON.stringify([
      {
        type: "LOGIN",
        realmId: "r",
        username: "alice",
        sessionId: "s1",
        details: {},
      },
      {
        type: "LOGIN_ERROR",
        realmId: "r",
        username: "alice",
        sessionId: "s2",
        details: {},
      },
    ]),
  );
  assert.deepEqual(hunt(events), []);
});
test("hunt flags broker login without federated link, not with one", () => {
  const events = parseLog(
    [
      JSON.stringify({
        type: "LOGIN",
        realmId: "shop",
        username: "alice",
        details: { identity_provider: "corp-entra" },
      }),
      JSON.stringify({
        type: "LOGIN",
        realmId: "shop",
        username: "carol",
        details: { identity_provider: "corp-entra" },
      }),
    ].join("\n"),
  );
  const findings = hunt(events, exposed()).filter(
    (f) => f.id === "BROKER_LOGIN_WITHOUT_LINK",
  );
  assert.deepEqual(
    findings.map((f) => f.username),
    ["carol"],
  );
});
test("parseLog accepts JSON array, wrapper object and JSONL", () => {
  assert.equal(parseLog('[{"type":"LOGIN"}]').length, 1);
  assert.equal(
    parseLog('{"events":[{"type":"LOGIN"},{"type":"LOGOUT"}]}').length,
    2,
  );
  assert.equal(
    parseLog('{"type":"LOGIN"}\n{"type":"LOGOUT"}\nnot json\n').length,
    2,
  );
  assert.equal(parseLog("").length, 0);
});

// --- reports ---
test("sarif is valid 2.1.0 shape with rules and results", () => {
  const result = analyze(
    parseExport(realm(), "r.json"),
    classifyVersion("26.8.2"),
  );
  const sarif = JSON.parse(scanSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 1);
  assert.ok(
    sarif.runs[0].results.some((x) => x.ruleId === "BROKER_ON_UNPATCHED"),
  );
});
test("product code makes no network calls", () => {
  for (const f of ["cli", "analyze", "realm", "hunt", "report", "version"]) {
    const src = readFileSync(
      new URL(`../src/${f}.ts`, import.meta.url),
      "utf8",
    );
    assert.ok(!/\bfetch\s*\(|node:http|node:https|node:net/.test(src), f);
  }
});
