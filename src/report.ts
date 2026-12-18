import type { RealmResult, ScanResult } from "./analyze.js";
import type { HuntFinding, LogDiagnostics } from "./hunt.js";
import type { VersionVerdict } from "./version.js";

export const CVE = "CVE-2026-127227";

function realmLine(r: RealmResult): string {
  const broker =
    r.brokerEnabled === null
      ? "broker: unknown (partial export)"
      : r.brokerEnabled
        ? `broker: ON (${r.enabledIdps.join(", ")})`
        : "broker: off";
  const users =
    r.realm.users === null
      ? "users: not exported"
      : `reachable users: ${r.reachableUsers.length}, reachable admins: ${r.reachableAdmins.length}`;
  const disabled = r.realm.enabled ? "" : "  realm: DISABLED (enabled: false)";
  return `${r.realm.name}  [${r.verdict}]  ${broker}  ${users}${disabled}`;
}

export function scanText(result: ScanResult): string {
  const lines: string[] = [
    `brokerreach scan - ${CVE} (Keycloak identity brokering)`,
    `version: ${result.version.raw ?? "(not declared)"} - ${result.version.state} (${result.version.reason})`,
    "",
  ];
  for (const r of result.realms) {
    lines.push(realmLine(r));
    for (const f of r.findings)
      lines.push(`  [${f.level}] ${f.id}: ${f.message}`);
    if (r.reachableAdmins.length) {
      lines.push(
        `  admins in reach: ${r.reachableAdmins.map((u) => `${u.username} (${u.adminVia.join("; ")})`).join(", ")}`,
      );
    }
  }
  lines.push("", `verdict: ${result.verdict}`);
  if (result.verdict !== "CONTAINED") {
    lines.push(
      `next: upgrade to ${result.version.fixedTarget}, then run: brokerreach playbook`,
    );
  }
  return lines.join("\n") + "\n";
}

export function scanJson(result: ScanResult): string {
  return (
    JSON.stringify(
      {
        tool: "brokerreach",
        cve: CVE,
        verdict: result.verdict,
        version: {
          declared: result.version.raw,
          product: result.version.product,
          state: result.version.state,
          fixedTarget: result.version.fixedTarget,
          reason: result.version.reason,
        },
        realms: result.realms.map((r) => ({
          realm: r.realm.name,
          source: r.realm.source,
          enabled: r.realm.enabled,
          verdict: r.verdict,
          brokerEnabled: r.brokerEnabled,
          enabledIdps: r.enabledIdps,
          registrationAllowed: r.realm.registrationAllowed,
          reachableUsers: r.reachableUsers.map((u) => u.username),
          reachableAdmins: r.reachableAdmins.map((u) => ({
            username: u.username,
            via: u.adminVia,
          })),
          findings: r.findings,
        })),
      },
      null,
      2,
    ) + "\n"
  );
}

export function scanSummary(result: ScanResult): string {
  const lines = [
    `## brokerreach - ${CVE}`,
    "",
    `**Verdict: ${result.verdict}** - declared version ` +
      `\`${result.version.raw ?? "not declared"}\` (${result.version.state}); ` +
      `fixed target: ${result.version.fixedTarget}.`,
    "",
    "| Realm | Verdict | Broker | Reachable users | Reachable admins |",
    "|---|---|---|---:|---:|",
  ];
  for (const r of result.realms) {
    lines.push(
      `| ${r.realm.name}${r.realm.enabled ? "" : " (disabled)"} | ${r.verdict} | ` +
        `${r.brokerEnabled === null ? "unknown" : r.brokerEnabled ? r.enabledIdps.join(", ") : "off"} | ` +
        `${r.realm.users === null ? "not exported" : r.reachableUsers.length} | ${r.reachableAdmins.length} |`,
    );
  }
  const notable = result.findings.filter((f) => f.level !== "info");
  if (notable.length) {
    lines.push("", "### Findings", "");
    for (const f of notable)
      lines.push(`- **[${f.level}] ${f.id}** (${f.realm}): ${f.message}`);
  }
  return lines.join("\n") + "\n";
}

export function scanSarif(result: ScanResult): string {
  const rules = [
    ...new Map(result.findings.map((f) => [f.id, f])).values(),
  ].map((f) => ({
    id: f.id,
    name: f.id,
    shortDescription: { text: f.id.replaceAll("_", " ").toLowerCase() },
    fullDescription: { text: `${CVE} broker reachability finding ${f.id}` },
    defaultConfiguration: {
      level:
        f.level === "exposed"
          ? "error"
          : f.level === "review"
            ? "warning"
            : "note",
    },
  }));
  const results = result.findings
    .filter((f) => f.level !== "info")
    .map((f) => ({
      ruleId: f.id,
      level: f.level === "exposed" ? "error" : "warning",
      message: { text: `[${f.realm}] ${f.message}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri:
                result.realms.find((r) => r.realm.name === f.realm)?.realm
                  .source ?? "realm-export.json",
            },
          },
        },
      ],
    }));
  return (
    JSON.stringify(
      {
        version: "2.1.0",
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        runs: [
          {
            tool: { driver: { name: "brokerreach", version: "0.1.0", rules } },
            results,
          },
        ],
      },
      null,
      2,
    ) + "\n"
  );
}

export function inventoryText(result: ScanResult): string {
  const lines = [`brokerreach inventory - ${CVE}`, ""];
  for (const r of result.realms) {
    lines.push(
      `realm ${r.realm.name} [${r.verdict}]${r.realm.enabled ? "" : " DISABLED (enabled: false)"}`,
    );
    const idps = r.realm.identityProviders;
    if (idps === null) lines.push("  identity providers: not in export");
    else if (!idps.length) lines.push("  identity providers: none");
    for (const p of idps ?? []) {
      lines.push(
        `  IdP ${p.alias} (${p.providerId}) ${p.enabled ? "ENABLED" : "disabled"}`,
      );
    }
    if (r.realm.users === null) {
      lines.push("  users: not in export");
    } else {
      for (const u of r.realm.users) {
        const reach = r.reachableUsers.includes(u)
          ? "REACHABLE"
          : "not reachable";
        const admin = u.isAdmin
          ? ` REALM-ADMIN (${u.adminVia.join("; ")})`
          : "";
        lines.push(
          `  user ${u.username}${u.enabled ? "" : " (disabled)"} - ${reach}${admin}`,
        );
      }
    }
    lines.push("");
  }
  return lines.join("\n");
}

export function explainText(
  result: ScanResult,
  realmName: string,
): string | null {
  const r = result.realms.find((x) => x.realm.name === realmName);
  if (!r) return null;
  const lines = [
    `realm ${r.realm.name}: ${r.verdict}${r.realm.enabled ? "" : " (realm DISABLED, enabled: false)"}`,
    `declared version: ${result.version.raw ?? "(not declared)"} - ${result.version.state}`,
    "",
    "reachability path:",
  ];
  if (!r.realm.enabled) {
    lines.push(
      "  realm is disabled, so it cannot accept broker logins today and is not EXPOSED;",
      "  the path below is what re-enabling it before patching would reopen",
    );
  }
  if (r.brokerEnabled === null) {
    lines.push(
      "  export omits identityProviders, so the broker path can neither be confirmed nor ruled out",
    );
  } else if (!r.brokerEnabled) {
    lines.push(
      "  no enabled identity provider, so the broker login path is closed in this export",
    );
  } else {
    for (const alias of r.enabledIdps) {
      lines.push(`  attacker with a valid account at IdP "${alias}"`);
      lines.push(
        "    -> broker login finishes, session does not record who completed it (CWE-841)",
      );
      lines.push(
        "    -> active user in the session is switched to a local user",
      );
    }
    if (r.realm.users === null) {
      lines.push("    -> reachable users unknown: export has no users field");
    } else if (!r.realm.enabled) {
      // Nobody is in reach while the realm is disabled, but never say
      // "no realm admin" when the export (and the
      // REALM_ADMIN_IF_REENABLED finding below) names one.
      const exportAdmins = r.realm.users.filter((u) => u.enabled && u.isAdmin);
      lines.push(
        "    -> 0 enabled local user(s) in reach while the realm is disabled" +
          (r.adminsIfReenabled.length
            ? `; re-enabling it would put ${r.usersIfReenabled.length} enabled ` +
              `local user(s) in reach, including realm admin: ` +
              r.adminsIfReenabled.map((u) => u.username).join(", ")
            : exportAdmins.length
              ? `; realm admin in this export: ` +
                `${exportAdmins.map((u) => u.username).join(", ")} ` +
                "(not in reach while the realm is disabled)"
              : "; no enabled realm admin in this export"),
      );
    } else {
      lines.push(
        `    -> ${r.reachableUsers.length} enabled local user(s) in reach` +
          (r.reachableAdmins.length
            ? `, including realm admin: ${r.reachableAdmins.map((u) => u.username).join(", ")}`
            : ", no realm admin among them in this export"),
      );
    }
  }
  lines.push("", "findings:");
  for (const f of r.findings)
    lines.push(`  [${f.level}] ${f.id}: ${f.message}`);
  return lines.join("\n") + "\n";
}

export function huntText(
  findings: HuntFinding[],
  eventCount: number,
  diagnostics?: LogDiagnostics,
): string {
  const lines = [`brokerreach hunt - ${CVE}`, `events read: ${eventCount}`];
  const bad =
    (diagnostics?.unparseableLines ?? 0) +
    (diagnostics?.malformedEntries ?? 0) +
    (diagnostics?.incompleteEvents ?? 0);
  if (diagnostics && (bad || !eventCount)) {
    lines.push(
      `warning: ${diagnostics.unparseableLines} unparseable line(s), ` +
        `${diagnostics.malformedEntries} malformed entr(ies), ` +
        `${diagnostics.incompleteEvents} incomplete event(s) - ` +
        "result is REVIEW/UNKNOWN, not clean",
    );
  }
  lines.push("");
  if (!findings.length) {
    if (eventCount && !bad) {
      lines.push("no broker-login abuse signs in the supplied log data");
      lines.push(
        "(absence in this export is not proof of absence on the server)",
      );
    } else {
      lines.push(
        "UNKNOWN: the supplied log data cannot support a clean conclusion",
      );
    }
  }
  for (const f of findings) {
    lines.push(
      `[${f.level}] ${f.id} ${f.time} realm=${f.realm || "?"}: ${f.message}`,
    );
  }
  return lines.join("\n") + "\n";
}

export function playbookText(
  version: VersionVerdict,
  result?: ScanResult,
): string {
  const exposed =
    result?.realms
      .filter((r) => r.verdict === "EXPOSED")
      .map((r) => r.realm.name) ?? [];
  const review =
    result?.realms
      .filter((r) => r.verdict === "REVIEW")
      .map((r) => r.realm.name) ?? [];
  const lines = [
    `brokerreach playbook - first hour for ${CVE}`,
    "",
    `1. Patch first. Target: ${version.fixedTarget}.`,
    "   Back up configuration and the database before upgrading.",
    "   Red Hat lists no mitigation that meets its criteria; patching is the fix.",
    "2. Until patched, shrink the broker path:",
    "   - disable identity providers you do not strictly need, realm by realm;",
    "   - turn off self-registration where it is on;",
    "   - restrict who can obtain a brokered account at the external IdP.",
    exposed.length
      ? `   EXPOSED realms in your scan: ${exposed.join(", ")}`
      : "",
    review.length ? `   REVIEW realms in your scan: ${review.join(", ")}` : "",
    "3. Hunt the logs you have (events + admin events since 15 Dec 2026):",
    "   brokerreach hunt <events.json|events.jsonl> --realms <realm-export.json>",
    "   Look for admin logins via a broker, sessions that switch username,",
    "   and broker logins for users with no federated link.",
    "4. Rotate what a realm admin could have touched if the hunt hits:",
    "   revoke sessions, rotate client secrets and realm keys, review new",
    "   users, role grants and identity provider changes in admin events.",
    "5. Re-scan after the upgrade and keep the gate in CI:",
    "   brokerreach scan <realm-export.json> --version <new-version>",
  ];
  return lines.filter((l) => l !== "").join("\n") + "\n";
}
