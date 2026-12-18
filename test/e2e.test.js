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
