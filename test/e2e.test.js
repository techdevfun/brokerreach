import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const ROOT = new URL("..", import.meta.url).pathname;
const CLI = join(ROOT, "dist/cli.js");
const run = (args, opts = {}) =>
  spawnSync("node", [CLI, ...args], { cwd: ROOT, encoding: "utf8", ...opts });

test("scan exposed example: EXPOSED, exit 1, admin named, secret redacted", () => {
  const r = run(["scan", "examples/exposed-realm.json", "--version", "26.8.2"]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /verdict: EXPOSED/);
  assert.match(r.stdout, /bob/);
  assert.ok(!r.stdout.includes("synthetic-example-secret-value"));
  assert.ok(!r.stdout.includes("synthetic-example-client-secret"));
});
test("scan clean example on patched version: CONTAINED, exit 0", () => {
  const r = run(["scan", "examples/clean-realm.json", "--version", "26.8.3"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /verdict: CONTAINED/);
});
test("scan without version is REVIEW exit 2, fail-on exposed exits 0", () => {
  assert.equal(run(["scan", "examples/exposed-realm.json"]).status, 2);
  assert.equal(
    run(["scan", "examples/exposed-realm.json", "--fail-on", "exposed"]).status,
    0,
  );
  assert.equal(
    run([
      "scan",
      "examples/exposed-realm.json",
      "--version",
      "26.8.2",
      "--fail-on",
      "never",
    ]).status,
    0,
  );
});
test("scan --json parses and carries verdict and admins", () => {
  const r = run([
    "scan",
    "examples/exposed-realm.json",
    "--version",
    "26.8.2",
    "--json",
  ]);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.verdict, "EXPOSED");
  assert.deepEqual(
    doc.realms[0].reachableAdmins.map((a) => a.username),
    ["bob"],
  );
});
test("scan writes sarif and summary files", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const sarif = join(dir, "out.sarif");
  const summary = join(dir, "summary.md");
  const r = run([
    "scan",
    "examples/exposed-realm.json",
    "--version",
    "26.8.2",
    "--sarif",
    sarif,
    "--summary",
    summary,
  ]);
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(readFileSync(sarif, "utf8")).version, "2.1.0");
  assert.match(readFileSync(summary, "utf8"), /Verdict: EXPOSED/);
});
test("scan accepts a directory of exports", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  writeFileSync(
    join(dir, "a.json"),
    readFileSync(join(ROOT, "examples/clean-realm.json")),
  );
  writeFileSync(
    join(dir, "b.json"),
    readFileSync(join(ROOT, "examples/exposed-realm.json")),
  );
  const r = run(["scan", dir, "--version", "26.8.2"]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /shop/);
  assert.match(r.stdout, /internal/);
});
test("inventory marks realm admin and reachable users", () => {
  const r = run([
    "inventory",
    "examples/exposed-realm.json",
    "--version",
    "26.8.2",
  ]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /IdP corp-entra \(oidc\) ENABLED/);
  assert.match(r.stdout, /user bob - REACHABLE REALM-ADMIN/);
});
test("explain shows the broker path for a realm", () => {
  const r = run([
    "explain",
    "shop",
    "examples/exposed-realm.json",
    "--version",
    "26.8.2",
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /active user in the session is switched/);
  assert.match(r.stdout, /including realm admin: bob/);
});
test("explain unknown realm errors with the known names", () => {
  const r = run([
    "explain",
    "nope",
    "examples/clean-realm.json",
    "--version",
    "26.8.3",
  ]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /internal/);
});
test("hunt example log exits 1 with admin-via-broker finding", () => {
  const r = run([
    "hunt",
    "examples/events.jsonl",
    "--realms",
    "examples/exposed-realm.json",
  ]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /ADMIN_LOGIN_VIA_BROKER/);
});
test("hunt clean log exits 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const log = join(dir, "events.json");
  writeFileSync(
    log,
    JSON.stringify([
      { type: "LOGIN", realmId: "internal", username: "erin", details: {} },
    ]),
  );
  const r = run(["hunt", log]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /no broker-login abuse signs/);
});
test("playbook names the fixed target for the declared line", () => {
  const r = run(["playbook", "--version", "7.6.10"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /RH SSO 7\.6\.15/);
  assert.match(r.stdout, /revoke sessions/);
});
test("version can come from a file and from the environment", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const vf = join(dir, "version.txt");
  writeFileSync(vf, "26.8.3\n");
  assert.equal(
    run(["scan", "examples/clean-realm.json", "--version-file", vf]).status,
    0,
  );
  const r = run(["scan", "examples/clean-realm.json"], {
    env: { ...process.env, BROKERREACH_VERSION: "26.8.3" },
  });
  assert.equal(r.status, 0);
});
test("bad input fails with a message, not a stack trace", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, "{not json");
  const r = run(["scan", bad, "--version", "26.8.3"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /invalid JSON/);
  assert.ok(!r.stderr.includes("    at "));
});
test("help lists every command", () => {
  const out = execFileSync("node", [CLI, "--help"], { encoding: "utf8" });
  for (const cmd of ["scan", "inventory", "explain", "hunt", "playbook"]) {
    assert.match(out, new RegExp(cmd));
  }
});

test("hunt garbage and empty logs exit 2 UNKNOWN, never 0 clean", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const garbage = join(dir, "garbage.jsonl");
  writeFileSync(garbage, "not json\nmore garbage\n");
  const r1 = run(["hunt", garbage]);
  assert.equal(r1.status, 2);
  assert.match(r1.stdout, /LOG_NO_PARSEABLE_EVENTS/);
  assert.match(r1.stdout, /2 unparseable/);
  assert.ok(!r1.stdout.includes("no broker-login abuse signs"));
  const empty = join(dir, "empty.jsonl");
  writeFileSync(empty, "");
  const r2 = run(["hunt", empty, "--json"]);
  assert.equal(r2.status, 2);
  const doc = JSON.parse(r2.stdout);
  assert.equal(doc.result, "REVIEW");
  assert.equal(doc.events, 0);
});
test("hunt partly broken log exits 2 with a warning count", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const log = join(dir, "events.jsonl");
  writeFileSync(
    log,
    [
      JSON.stringify({
        type: "LOGIN",
        realmId: "internal",
        username: "erin",
        details: {},
      }),
      "broken line",
    ].join("\n"),
  );
  const r = run(["hunt", log]);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /warning: 1 unparseable/);
  assert.match(r.stdout, /LOG_DATA_INCOMPLETE/);
});
test("explain exits on the explained realm verdict, not the worst", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const file = join(dir, "two-realms.json");
  const exposedDoc = JSON.parse(
    readFileSync(join(ROOT, "examples/exposed-realm.json"), "utf8"),
  );
  const cleanDoc = JSON.parse(
    readFileSync(join(ROOT, "examples/clean-realm.json"), "utf8"),
  );
  writeFileSync(file, JSON.stringify([exposedDoc, cleanDoc]));
  // On 26.8.2 shop is EXPOSED and internal is REVIEW (broker off,
  // unpatched). Explaining internal must exit 2, not shop's 1.
  const internal = run(["explain", "internal", file, "--version", "26.8.2"]);
  assert.equal(internal.status, 2);
  assert.match(internal.stdout, /realm internal: REVIEW/);
  const shop = run(["explain", "shop", file, "--version", "26.8.2"]);
  assert.equal(shop.status, 1);
});
test("scan disabled realm is REVIEW exit 2, not EXPOSED", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const file = join(dir, "disabled.json");
  const doc = JSON.parse(
    readFileSync(join(ROOT, "examples/exposed-realm.json"), "utf8"),
  );
  doc.enabled = false;
  writeFileSync(file, JSON.stringify(doc));
  const r = run(["scan", file, "--version", "26.8.2"]);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /verdict: REVIEW/);
  assert.match(r.stdout, /DISABLED \(enabled: false\)/);
  assert.ok(!r.stdout.includes("[exposed]"));
});
test("scan on 26.9.0 and 27.0.0 is REVIEW unknown, not contained", () => {
  for (const version of ["26.9.0", "27.0.0"]) {
    const r = run([
      "scan",
      "examples/exposed-realm.json",
      "--version",
      version,
    ]);
    assert.equal(r.status, 2, version);
    assert.match(r.stdout, /unknown/);
    assert.match(r.stdout, /verdict: REVIEW/);
  }
});

test("hunt --realms reads every export file after the flag", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const shop = join(dir, "shop.json");
  const other = join(dir, "other.json");
  const log = join(dir, "events.json");
  const base = {
    enabled: true,
    identityProviders: [
      { alias: "corp", providerId: "oidc", enabled: true, config: {} },
    ],
  };
  writeFileSync(
    shop,
    JSON.stringify({
      ...base,
      realm: "shop",
      users: [{ username: "bob", enabled: true, realmRoles: ["admin"] }],
    }),
  );
  writeFileSync(
    other,
    JSON.stringify({
      ...base,
      realm: "other",
      users: [
        {
          username: "bob",
          enabled: true,
          federatedIdentities: [{ identityProvider: "corp" }],
        },
      ],
    }),
  );
  writeFileSync(
    log,
    JSON.stringify([
      {
        type: "LOGIN",
        realmId: "other",
        username: "bob",
        details: { identity_provider: "corp" },
      },
    ]),
  );
  // Both files after one --realms: the second file must be read, so
  // bob's link in "other" is seen and the hunt is clean either order.
  for (const realms of [
    [shop, other],
    [other, shop],
  ]) {
    const r = run(["hunt", log, "--realms", ...realms]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /no broker-login abuse signs/);
  }
  // An unreadable export after --realms is a clear error, never a
  // silently dropped file.
  const missing = join(dir, "missing.json");
  const bad = run(["hunt", log, "--realms", shop, missing]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /cannot read realm export/);
  assert.ok(bad.stderr.includes("missing.json"));
  // --realms with no path, and stray positional arguments, error out.
  assert.equal(run(["hunt", log, "--realms", "--json"]).status, 2);
  const stray = run(["hunt", log, other]);
  assert.equal(stray.status, 2);
  assert.match(stray.stderr, /unexpected extra argument/);
});
test("hunt broker login without --realms exits 2 REVIEW, not NO_SIGNS", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const log = join(dir, "events.json");
  writeFileSync(
    log,
    JSON.stringify([
      {
        type: "LOGIN",
        realmId: "shop",
        username: "bob",
        details: { identity_provider: "corp" },
      },
    ]),
  );
  const r = run(["hunt", log, "--json"]);
  assert.equal(r.status, 2);
  const doc = JSON.parse(r.stdout);
  assert.equal(doc.result, "REVIEW");
  assert.ok(
    doc.findings.some(
      (f) =>
        f.id === "FEDERATED_LINK_UNKNOWN" &&
        /realm exports not supplied, admin\/link checks not run/.test(
          f.message,
        ),
    ),
  );
  const text = run(["hunt", log]);
  assert.equal(text.status, 2);
  assert.ok(!text.stdout.includes("no broker-login abuse signs"));
});
test("explain disabled realm wording matches the re-enable finding", () => {
  const dir = mkdtempSync(join(tmpdir(), "brokerreach-"));
  const file = join(dir, "disabled.json");
  const doc = JSON.parse(
    readFileSync(join(ROOT, "examples/exposed-realm.json"), "utf8"),
  );
  doc.enabled = false;
  writeFileSync(file, JSON.stringify(doc));
  const r = run(["explain", "shop", file, "--version", "26.8.2"]);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /including realm admin: bob/);
  assert.match(r.stdout, /REALM_ADMIN_IF_REENABLED/);
  assert.ok(!r.stdout.includes("no realm admin"));
});
test("--help after every command prints help and exits 0", () => {
  for (const cmd of ["scan", "inventory", "explain", "hunt", "playbook"]) {
    const r = run([cmd, "--help"]);
    assert.equal(r.status, 0, cmd);
    assert.match(r.stdout, /brokerreach hunt/);
    assert.equal(run([cmd, "-h"]).status, 0, cmd);
  }
});
