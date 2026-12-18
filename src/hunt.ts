import type { Realm } from "./realm.js";

/**
 * Hunt Keycloak event / admin-event exports for broker-login abuse signs.
 * Works only on log data the user supplies; nothing is fetched.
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

/** Parse JSON array, `{events:[...]}`, single object, or JSONL text. */
export function parseLog(text: string): LogEvent[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  const fromDoc = (doc: unknown): LogEvent[] | null => {
    if (Array.isArray(doc)) return doc.filter(isObj).map(normalizeEvent);
    if (isObj(doc)) {
      for (const key of ["events", "adminEvents", "admin-events", "items"]) {
        if (Array.isArray(doc[key]))
          return (doc[key] as unknown[]).filter(isObj).map(normalizeEvent);
      }
      return [normalizeEvent(doc)];
    }
    return null;
  };
  try {
    const parsed = fromDoc(JSON.parse(trimmed));
    if (parsed) return parsed;
  } catch {
    // fall through to JSONL
  }
  const events: LogEvent[] = [];
  for (const line of trimmed.split("\n")) {
    const l = line.trim();
    if (!l) continue;
    try {
      const doc: unknown = JSON.parse(l);
      if (isObj(doc)) events.push(normalizeEvent(doc));
    } catch {
      // skip unparseable lines; hunt reports what it could read
    }
  }
  return events;
}

const LOGIN_TYPES = new Set([
  "LOGIN",
  "CODE_TO_TOKEN",
  "IDENTITY_PROVIDER_LOGIN",
  "BROKER_LOGIN",
]);
const isLogin = (e: LogEvent): boolean =>
  e.kind === "event" && LOGIN_TYPES.has(e.type.toUpperCase());
const iso = (t: number | null): string =>
  t ? new Date(t).toISOString() : "unknown time";

export function hunt(events: LogEvent[], realms: Realm[] = []): HuntFinding[] {
  const findings: HuntFinding[] = [];
  const admins = new Map<string, Set<string>>(); // realm -> usernames
  const federated = new Map<string, Set<string>>(); // username -> providers
  for (const realm of realms) {
    for (const u of realm.users ?? []) {
      if (u.isAdmin) {
        if (!admins.has(realm.name)) admins.set(realm.name, new Set());
        admins.get(realm.name)!.add(u.username);
      }
      if (u.federatedProviders.length)
        federated.set(u.username, new Set(u.federatedProviders));
    }
  }
  const allAdmins = new Set([...admins.values()].flatMap((s) => [...s]));
  const isAdminUser = (e: LogEvent): boolean =>
    allAdmins.has(e.username) || e.username === "admin";

  const brokerLogins = events.filter((e) => isLogin(e) && e.identityProvider);

  // H1: admin account signed in through a broker.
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
    if (!bySession.has(e.sessionId)) bySession.set(e.sessionId, []);
    bySession.get(e.sessionId)!.push(e);
  }
  for (const [session, list] of bySession) {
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

  // H3: broker login followed by an admin operation as the same user.
  const adminOps = events.filter((e) => e.kind === "admin-event");
  for (const login of brokerLogins) {
    if (login.time === null) continue;
    const op = adminOps.find(
      (a) =>
        a.username === login.username &&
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

  // H4: broker login for a user with no federated link in the export.
  if (realms.length) {
    for (const e of brokerLogins) {
      const linked = federated.get(e.username);
      if (e.username && (!linked || !linked.has(e.identityProvider))) {
        findings.push({
          id: "BROKER_LOGIN_WITHOUT_LINK",
          level: "review",
          message:
            `"${e.username}" logged in via "${e.identityProvider}" but the realm export ` +
            "shows no federated identity link for that provider",
          username: e.username,
          realm: e.realm,
          time: iso(e.time),
        });
      }
    }
  }

  return findings;
}
