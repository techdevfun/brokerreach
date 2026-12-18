import type { Realm } from "./realm.js";

/**
 * Hunt Keycloak event / admin-event exports for broker-login abuse signs.
 * Works only on log data the user supplies; nothing is fetched.
 *
 * Data quality is part of the verdict: a garbage, empty or partial log
 * must never read as "no signs". Unparseable lines, malformed entries
 * and events missing the fields the rules need produce a REVIEW
 * (UNKNOWN) finding, and zero parseable events is never clean.
 * Admin and federated-link checks are scoped to the event's own realm:
 * being an admin in realm A says nothing about realm B.
 */

export interface LogEvent {
  kind: "event" | "admin-event";
  type: string;
  realm: string;
  username: string;
  userId: string;
  identityProvider: string;
  sessionId: string;
  ip: string;
  time: number | null;
  raw: Record<string, unknown>;
}

export interface HuntFinding {
  id: string;
  level: "exposed" | "review";
  message: string;
  username: string;
  realm: string;
  time: string;
}

export interface LogDiagnostics {
  /** Non-empty lines that are not valid JSON at all. */
  unparseableLines: number;
  /** Parsed entries that are not usable events (not an object, no type). */
  malformedEntries: number;
  /** Login/admin events missing username or realm, so rules cannot judge them. */
  incompleteEvents: number;
}

export interface ParsedLog {
  events: LogEvent[];
  diagnostics: LogDiagnostics;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");

function eventTime(e: Obj): number | null {
  const t = e.time ?? e.timestamp ?? e.createdTimestamp;
  if (typeof t === "number") return t < 1e12 ? t * 1000 : t;
  if (typeof t === "string") {
    const parsed = Date.parse(t);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

export function normalizeEvent(e: Obj): LogEvent {
  const details = isObj(e.details) ? e.details : {};
  const auth = isObj(e.authDetails) ? e.authDetails : {};
  const isAdmin = typeof e.operationType === "string" || "authDetails" in e;
  return {
    kind: isAdmin ? "admin-event" : "event",
    type: str(e.type) || str(e.operationType) || str(e.resourceType),
    realm:
      str(e.realmId) || str(e.realmName) || str(e.realm) || str(auth.realmId),
    username:
      str(e.username) ||
      str(details.username) ||
      str(auth.username) ||
      str(details.target_username),
    userId: str(e.userId) || str(auth.userId),
    identityProvider:
      str(details.identity_provider) ||
      str(e.identityProvider) ||
      str(details.identityProvider) ||
      str(e.identity_provider),
    sessionId: str(e.sessionId) || str(details.session_id) || str(e.session_id),
    ip: str(e.ipAddress) || str(auth.ipAddress),
    time: eventTime(e),
    raw: e,
  };
}

const LOGIN_TYPES = new Set([
  "LOGIN",
  "CODE_TO_TOKEN",
  "IDENTITY_PROVIDER_LOGIN",
  "BROKER_LOGIN",
]);
const isLogin = (e: LogEvent): boolean =>
  e.kind === "event" && LOGIN_TYPES.has(e.type.toUpperCase());

/** An entry is a usable event only if it carries a recognisable type. */
const hasType = (e: Obj): boolean =>
  Boolean(str(e.type) || str(e.operationType) || str(e.resourceType));

/**
 * Parse JSON array, `{events:[...]}`, single object, or JSONL text,
 * counting everything that could not be read instead of dropping it
 * silently.
 */
export function parseLogDetailed(text: string): ParsedLog {
  const diagnostics: LogDiagnostics = {
    unparseableLines: 0,
    malformedEntries: 0,
    incompleteEvents: 0,
  };
  const events: LogEvent[] = [];
  const take = (entry: unknown): void => {
    if (!isObj(entry) || !hasType(entry)) {
      diagnostics.malformedEntries++;
      return;
    }
    events.push(normalizeEvent(entry));
  };

  const trimmed = text.trim();
  if (trimmed) {
    let doc: unknown;
    let wholeParsed = true;
    try {
      doc = JSON.parse(trimmed);
    } catch {
      wholeParsed = false;
    }
    if (wholeParsed) {
      if (Array.isArray(doc)) {
        for (const entry of doc) take(entry);
      } else if (isObj(doc)) {
        const key = ["events", "adminEvents", "admin-events", "items"].find(
          (k) => k in doc,
        );
        if (key && Array.isArray(doc[key])) {
          for (const entry of doc[key] as unknown[]) take(entry);
        } else if (key) {
          diagnostics.malformedEntries++;
        } else {
          take(doc);
        }
      } else {
        diagnostics.malformedEntries++;
      }
    } else {
      // JSONL: one event per line; count lines that do not parse.
      for (const line of trimmed.split("\n")) {
        const l = line.trim();
        if (!l) continue;
        try {
          take(JSON.parse(l));
        } catch {
          diagnostics.unparseableLines++;
        }
      }
    }
  }

  diagnostics.incompleteEvents = events.filter(
    (e) =>
      (isLogin(e) || e.kind === "admin-event") && (!e.username || !e.realm),
  ).length;
  return { events, diagnostics };
}

/** Parse a log and return just the usable events. */
export function parseLog(text: string): LogEvent[] {
  return parseLogDetailed(text).events;
}

const iso = (t: number | null): string =>
  t ? new Date(t).toISOString() : "unknown time";

export function hunt(
  events: LogEvent[],
  realms: Realm[] = [],
  diagnostics?: LogDiagnostics,
): HuntFinding[] {
  const findings: HuntFinding[] = [];

  // Data quality first: broken or empty input is UNKNOWN, never clean.
  const unparseable = diagnostics?.unparseableLines ?? 0;
  const malformed = diagnostics?.malformedEntries ?? 0;
  const incomplete =
    diagnostics?.incompleteEvents ??
    events.filter(
      (e) =>
        (isLogin(e) || e.kind === "admin-event") && (!e.username || !e.realm),
    ).length;
  if (!events.length) {
    findings.push({
      id: "LOG_NO_PARSEABLE_EVENTS",
      level: "review",
      message:
        `no parseable events in the supplied log (${unparseable} unparseable ` +
        `line(s), ${malformed} malformed entr(ies)); the hunt result is ` +
        "UNKNOWN, not clean - an empty or broken log proves nothing",
      username: "",
      realm: "",
      time: "unknown time",
    });
  } else if (unparseable || malformed || incomplete) {
    findings.push({
      id: "LOG_DATA_INCOMPLETE",
      level: "review",
      message:
        `log data is incomplete: ${unparseable} unparseable line(s), ` +
        `${malformed} malformed entr(ies), ${incomplete} event(s) missing ` +
        "username or realm were not assessed; absence of signs in the " +
        "parseable portion is not a clean result",
      username: "",
      realm: "",
      time: "unknown time",
    });
  }

  // Admin and federated-link data, scoped per realm. A username that is
  // an admin (or linked) in one realm means nothing in another.
  const realmByName = new Map(realms.map((r) => [r.name, r]));
  const adminsByRealm = new Map<string, Set<string>>();
  const federatedByRealm = new Map<string, Map<string, Set<string>>>();
  const knownUsersByRealm = new Map<string, Set<string>>();
  for (const realm of realms) {
    const admins = new Set<string>();
    const federated = new Map<string, Set<string>>();
    const known = new Set<string>();
    for (const u of realm.users ?? []) {
      known.add(u.username);
      if (u.isAdmin) admins.add(u.username);
      if (u.federatedProviders.length)
        federated.set(u.username, new Set(u.federatedProviders));
    }
    adminsByRealm.set(realm.name, admins);
    federatedByRealm.set(realm.name, federated);
    knownUsersByRealm.set(realm.name, known);
  }
  const isAdminUser = (e: LogEvent): boolean => {
    const exported = realmByName.get(e.realm);
    if (exported?.users) {
      return adminsByRealm.get(e.realm)?.has(e.username) ?? false;
    }
    if (exported) return false; // users not exported: unknown, not admin
    // No export data for this realm: only the literal master-realm
    // admin account name is treated as an admin signal.
    return e.username === "admin";
  };

  const brokerLogins = events.filter((e) => isLogin(e) && e.identityProvider);

  // H1: admin account signed in through a broker, in its own realm.
  for (const e of brokerLogins) {
    if (isAdminUser(e)) {
      findings.push({
        id: "ADMIN_LOGIN_VIA_BROKER",
        level: "exposed",
        message:
          `admin user "${e.username}" logged in via identity provider "${e.identityProvider}"` +
          (e.ip ? ` from ${e.ip}` : ""),
        username: e.username,
        realm: e.realm,
        time: iso(e.time),
      });
    }
  }

  // H2: one session, more than one username, at least one broker login.
  const bySession = new Map<string, LogEvent[]>();
  for (const e of events) {
    if (!e.sessionId || !e.username) continue;
    const key = `${e.realm}\u0000${e.sessionId}`;
    if (!bySession.has(key)) bySession.set(key, []);
    bySession.get(key)!.push(e);
  }
  for (const list of bySession.values()) {
    const session = list[0]?.sessionId ?? "";
    const users = [...new Set(list.map((e) => e.username))];
    if (users.length > 1 && list.some((e) => e.identityProvider)) {
      findings.push({
        id: "SESSION_USER_SWITCH",
        level: "exposed",
        message:
          `session ${session} carries ${users.length} usernames (${users.join(", ")}) ` +
          "and a broker login; the CVE switches the active user inside one session",
        username: users.join(", "),
        realm: list[0]?.realm ?? "",
        time: iso(list[0]?.time ?? null),
      });
    }
  }

  // H3: broker login followed by an admin operation as the same user
  // in the same realm.
  const adminOps = events.filter((e) => e.kind === "admin-event");
  for (const login of brokerLogins) {
    if (login.time === null) continue;
    const op = adminOps.find(
      (a) =>
        a.username === login.username &&
        a.realm === login.realm &&
        a.time !== null &&
        a.time >= login.time! &&
        a.time - login.time! <= 60 * 60 * 1000,
    );
    if (op) {
      findings.push({
        id: "BROKER_LOGIN_THEN_ADMIN_OP",
        level: "review",
        message:
          `"${login.username}" logged in via "${login.identityProvider}" and an admin ` +
          `operation (${op.type || "admin event"}) followed within an hour`,
        username: login.username,
        realm: login.realm,
        time: iso(login.time),
      });
    }
  }

  // H4: broker login for a user with no federated link in that realm's
  // export. Missing export data is UNKNOWN, never a WITHOUT_LINK claim
  // and never a clean NO_SIGNS: that holds when no export was supplied
  // at all, exactly as when the supplied exports miss the event's
  // realm. Rules that need no export (H1 literal admin, H2, H3) above
  // still report their real signs alongside this UNKNOWN.
  {
    const unchecked = new Map<string, { count: number; first: LogEvent }>();
    for (const e of brokerLogins) {
      const exported = realmByName.get(e.realm);
      if (!exported || exported.users === null) {
        const slot = unchecked.get(e.realm);
        if (slot) slot.count++;
        else unchecked.set(e.realm, { count: 1, first: e });
        continue;
      }
      const linked = federatedByRealm.get(e.realm)?.get(e.username);
      if (e.username && (!linked || !linked.has(e.identityProvider))) {
        const known = knownUsersByRealm.get(e.realm)?.has(e.username);
        findings.push({
          id: "BROKER_LOGIN_WITHOUT_LINK",
          level: "review",
          message: known
            ? `"${e.username}" logged in via "${e.identityProvider}" but the realm export ` +
              "shows no federated identity link for that provider"
            : `"${e.username}" logged in via "${e.identityProvider}" but the ` +
              `export for realm "${e.realm}" does not contain that user, ` +
              "so no federated identity link is shown",
          username: e.username,
          realm: e.realm,
          time: iso(e.time),
        });
      }
    }
    for (const [realmName, slot] of unchecked) {
      const exported = realmByName.get(realmName);
      findings.push({
        id: "FEDERATED_LINK_UNKNOWN",
        level: "review",
        message:
          `${slot.count} broker login(s) in realm "${realmName || "?"}" could ` +
          "not be checked for admin status or a federated link: " +
          (exported
            ? "the realm export has no users field"
            : realms.length
              ? "no export for that realm was supplied"
              : "realm exports not supplied, admin/link checks not run") +
          "; missing data is UNKNOWN, not a clean link check",
        username: "",
        realm: realmName,
        time: iso(slot.first.time),
      });
    }
  }

  return findings;
}
