import type { Realm, RealmUser } from "./realm.js";
import type { VersionVerdict } from "./version.js";

export type Verdict = "EXPOSED" | "REVIEW" | "CONTAINED";

export interface Finding {
  id: string;
  level: "exposed" | "review" | "info";
  realm: string;
  message: string;
}

export interface RealmResult {
  realm: Realm;
  verdict: Verdict;
  brokerEnabled: boolean | null; // null = export does not say
  enabledIdps: string[];
  reachableUsers: RealmUser[];
  reachableAdmins: RealmUser[];
  // Reach if a disabled realm were re-enabled (empty for enabled
  // realms, where reachable* already says it). Keeps explain wording
  // consistent with REALM_ADMIN_IF_REENABLED.
  usersIfReenabled: RealmUser[];
  adminsIfReenabled: RealmUser[];
  findings: Finding[];
}

export interface ScanResult {
  verdict: Verdict;
  version: VersionVerdict;
  realms: RealmResult[];
  findings: Finding[];
}

const RANK: Record<Verdict, number> = { CONTAINED: 0, REVIEW: 1, EXPOSED: 2 };

export function worst(a: Verdict, b: Verdict): Verdict {
  return RANK[a] >= RANK[b] ? a : b;
}

export function analyzeRealm(
  realm: Realm,
  version: VersionVerdict,
): RealmResult {
  const findings: Finding[] = [];
  const add = (id: string, level: Finding["level"], message: string): void => {
    findings.push({ id, level, realm: realm.name, message });
  };

  const enabledIdps = (realm.identityProviders ?? []).filter((p) => p.enabled);
  const brokerEnabled: boolean | null =
    realm.identityProviders === null ? null : enabledIdps.length > 0;
  const enabledUsers = (realm.users ?? []).filter((u) => u.enabled);
  // The CVE lets a brokered login finish as any local user, so while the
  // broker path is open and the version is not confirmed patched, every
  // enabled local user is reachable through it. A disabled realm cannot
  // accept logins at all, so nobody is reachable through it today; the
  // would-be reach is still recorded for the re-enable warning below.
  const pathOpen = brokerEnabled === true && version.state !== "patched";
  const wouldBeReachable = pathOpen ? enabledUsers : [];
  const reachableUsers = realm.enabled ? wouldBeReachable : [];
  const reachableAdmins = reachableUsers.filter((u) => u.isAdmin);
  const wouldBeAdmins = wouldBeReachable.filter((u) => u.isAdmin);

  let verdict: Verdict;
  if (brokerEnabled === null) {
    verdict = "REVIEW";
    add(
      "BROKERING_UNKNOWN",
      "review",
      "export has no identityProviders field (partial export); brokering state cannot be proven off",
    );
  } else if (brokerEnabled && version.state === "vulnerable") {
    verdict = "EXPOSED";
    add(
      "BROKER_ON_UNPATCHED",
      realm.enabled ? "exposed" : "review",
      `identity brokering is on (${enabledIdps.map((p) => p.alias).join(", ")}) ` +
        `and the declared version is before the fixed release (${version.fixedTarget})`,
    );
  } else if (brokerEnabled && version.state === "unknown") {
    verdict = "REVIEW";
    add(
      "BROKER_VERSION_UNKNOWN",
      "review",
      `identity brokering is on (${enabledIdps.map((p) => p.alias).join(", ")}) ` +
        "but the version is not confirmed patched",
    );
  } else if (brokerEnabled && version.state === "patched") {
    verdict = "CONTAINED";
    add(
      "BROKER_ON_PATCHED",
      "info",
      "identity brokering is on and the declared version carries the fix; still hunt past logins",
    );
  } else if (!brokerEnabled && version.state === "patched") {
    verdict = "CONTAINED";
    add(
      "NO_BROKER_PATCHED",
      "info",
      "no enabled identity provider and the version carries the fix",
    );
  } else {
    verdict = "REVIEW";
    add(
      "NO_BROKER_UNPATCHED",
      "review",
      "no enabled identity provider today, but the version is not confirmed patched; " +
        "enabling one IdP would open the path",
    );
  }

  // A disabled realm cannot accept broker logins, so it is never
  // EXPOSED today. Cap at REVIEW: the configuration is one re-enable
  // away from the verdict above, which is exactly what REVIEW means.
  if (!realm.enabled && verdict === "EXPOSED") verdict = "REVIEW";

  if (reachableAdmins.length) {
    add(
      "REALM_ADMIN_REACHABLE",
      "exposed",
      `realm admin reachable through the broker path: ${reachableAdmins.map((u) => u.username).join(", ")}`,
    );
  }
  if (!realm.enabled && wouldBeAdmins.length) {
    add(
      "REALM_ADMIN_IF_REENABLED",
      "review",
      `realm admin would be reachable through the broker path if this disabled realm were re-enabled: ${wouldBeAdmins.map((u) => u.username).join(", ")}`,
    );
  }
  if (pathOpen && realm.users === null) {
    add(
      "USERS_NOT_EXPORTED",
      "review",
      "export has no users field; reachable users and admins cannot be counted",
    );
  }
  if (brokerEnabled && realm.registrationAllowed) {
    add(
      "BROKER_OPEN_REGISTRATION",
      verdict === "EXPOSED" ? "exposed" : "review",
      "self-registration is allowed while brokering is on; getting a brokered account may be open to anyone",
    );
  }
  const idpSecrets = (realm.identityProviders ?? []).filter(
    (p) => p.secretPresent,
  ).length;
  const secretParts = [
    `${idpSecrets} identity provider`,
    `${realm.clientSecretCount} client`,
  ];
  if (realm.clientAttributeSecretCount) {
    secretParts.push(`${realm.clientAttributeSecretCount} client attribute`);
  }
  if (realm.userCredentialCount) {
    secretParts.push(`${realm.userCredentialCount} user credential`);
  }
  if (
    idpSecrets ||
    realm.clientSecretCount ||
    realm.clientAttributeSecretCount ||
    realm.userCredentialCount
  ) {
    add(
      "SECRET_IN_EXPORT",
      "review",
      `export carries secret values (${secretParts.join(", ")}); ` +
        "values are redacted here, but treat the export file itself as a credential",
    );
  }
  if (!realm.enabled) {
    add(
      "REALM_DISABLED",
      verdict === "CONTAINED" ? "info" : "review",
      "realm is disabled (enabled: false) in the export, so it cannot accept " +
        "broker logins and is not EXPOSED today; re-enabling it before " +
        "patching would reopen the broker path",
    );
  }

  return {
    realm,
    verdict,
    brokerEnabled,
    enabledIdps: enabledIdps.map((p) => p.alias),
    reachableUsers,
    reachableAdmins,
    usersIfReenabled: realm.enabled ? [] : wouldBeReachable,
    adminsIfReenabled: realm.enabled ? [] : wouldBeAdmins,
    findings,
  };
}

export function analyze(realms: Realm[], version: VersionVerdict): ScanResult {
  const results = realms.map((r) => analyzeRealm(r, version));
  const verdict = results.reduce<Verdict>(
    (acc, r) => worst(acc, r.verdict),
    "CONTAINED",
  );
  return {
    verdict,
    version,
    realms: results,
    findings: results.flatMap((r) => r.findings),
  };
}

/** Exit code for a verdict under a --fail-on gate. */
export function exitCode(
  verdict: Verdict,
  failOn: "exposed" | "review" | "never",
): number {
  if (failOn === "never" || verdict === "CONTAINED") return 0;
  if (verdict === "EXPOSED") return 1;
  return failOn === "review" ? 2 : 0;
}
