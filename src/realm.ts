/**
 * Keycloak realm export parsing.
 *
 * Accepts the shapes `kc.sh export`, the admin console partial export and
 * the Admin REST API produce: a single realm object, an array of realms,
 * `{ realms: [...] }`, or a users-only file. Secret values are never kept:
 * only the fact that a secret-bearing field was present is recorded.
 */

export interface IdentityProvider {
  alias: string;
  providerId: string;
  enabled: boolean;
  secretPresent: boolean;
}

export interface RealmUser {
  username: string;
  enabled: boolean;
  realmRoles: string[];
  clientRoles: Record<string, string[]>;
  groups: string[];
  federatedProviders: string[];
  isAdmin: boolean;
  adminVia: string[];
}

export interface Realm {
  name: string;
  source: string;
  enabled: boolean;
  registrationAllowed: boolean;
  /** null when the export omits identityProviders entirely (partial export). */
  identityProviders: IdentityProvider[] | null;
  /** null when the export omits users entirely. */
  users: RealmUser[] | null;
  /** Clients carrying a real `secret` value. Values are never kept. */
  clientSecretCount: number;
  /** Sensitive client attribute values (apiKey and friends), counted only. */
  clientAttributeSecretCount: number;
  /** User credential entries carrying secret material, counted only. */
  userCredentialCount: number;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function asStrings(v: unknown): string[] {
  return asArray(v).filter((x): x is string => typeof x === "string");
}
function str(v: unknown, fallback = ""): string {
  return typeof v === "string" && v ? v : fallback;
}

const SECRET_KEYS =
  /secret|password|privatekey|private_key|bindcredential|apikey|api_key|api-key/i;

/** A real secret value, not a masked or vault-placeholder stand-in. */
function isRealSecret(v: unknown): v is string {
  return (
    typeof v === "string" &&
    v.length > 0 &&
    !/^\*+$/.test(v) &&
    !v.startsWith("${")
  );
}

function hasSecretValue(config: unknown): boolean {
  if (!isObj(config)) return false;
  return Object.entries(config).some(
    ([k, v]) => SECRET_KEYS.test(k) && isRealSecret(v),
  );
}

/** Count sensitive attribute values on a client (apiKey and friends). */
function countAttributeSecrets(attributes: unknown): number {
  if (!isObj(attributes)) return 0;
  return Object.entries(attributes).filter(
    ([k, v]) => SECRET_KEYS.test(k) && isRealSecret(v),
  ).length;
}

/**
 * Count user credential entries that carry secret material. Keycloak
 * exports put it in `secretData` (a JSON string holding the password
 * hash and salt); older shapes use `value` or `hash`. Only the count is
 * kept, never the material itself.
 */
function countUserCredentials(users: unknown): number {
  let count = 0;
  for (const u of asArray(users)) {
    if (!isObj(u)) continue;
    for (const cred of asArray(u.credentials)) {
      if (!isObj(cred)) continue;
      if (
        isRealSecret(cred.secretData) ||
        isRealSecret(cred.value) ||
        isRealSecret(cred.hash) ||
        isRealSecret(cred.password)
      ) {
        count++;
      }
    }
  }
  return count;
}

/** Client roles in realm-management that amount to realm administration. */
export const ADMIN_CLIENT_ROLES = new Set([
  "realm-admin",
  "manage-realm",
  "manage-users",
  "manage-clients",
  "manage-identity-providers",
  "manage-authorization",
  "impersonation",
]);

interface RoleDef {
  realmComposites: string[];
  clientComposites: Record<string, string[]>;
}

function parseRoleDefs(realm: Obj): Map<string, RoleDef> {
  const defs = new Map<string, RoleDef>();
  const roles = isObj(realm.roles) ? realm.roles : {};
  for (const r of asArray(roles.realm)) {
    if (!isObj(r) || !str(r.name)) continue;
    const comp = isObj(r.composites) ? r.composites : {};
    const client: Record<string, string[]> = {};
    if (isObj(comp.client)) {
      for (const [cid, list] of Object.entries(comp.client))
        client[cid] = asStrings(list);
    }
    defs.set(str(r.name), {
      realmComposites: asStrings(comp.realm),
      clientComposites: client,
    });
  }
  return defs;
}

interface GroupDef {
  realmRoles: string[];
  clientRoles: Record<string, string[]>;
}

function parseGroups(realm: Obj): Map<string, GroupDef> {
  const groups = new Map<string, GroupDef>();
  const walk = (list: unknown[], parentPath: string): void => {
    for (const g of list) {
      if (!isObj(g)) continue;
      const name = str(g.name);
      const path = str(
        g.path,
        parentPath ? `${parentPath}/${name}` : `/${name}`,
      );
      const client: Record<string, string[]> = {};
      if (isObj(g.clientRoles)) {
        for (const [cid, roles] of Object.entries(g.clientRoles))
          client[cid] = asStrings(roles);
      }
      const def: GroupDef = {
        realmRoles: asStrings(g.realmRoles),
        clientRoles: client,
      };
      groups.set(path, def);
      if (name) groups.set(name, def);
      walk(asArray(g.subGroups), path);
    }
  };
  walk(asArray(realm.groups), "");
  return groups;
}

/** Expand realm roles through composites (cycle-safe) and collect client roles. */
function expandRoles(
  realmRoles: string[],
  clientRoles: Record<string, string[]>,
  defs: Map<string, RoleDef>,
): { realm: Set<string>; client: Record<string, Set<string>> } {
  const realm = new Set<string>();
  const client: Record<string, Set<string>> = {};
  const addClient = (cid: string, roles: string[]): void => {
    client[cid] ??= new Set();
    for (const r of roles) client[cid].add(r);
  };
  for (const [cid, roles] of Object.entries(clientRoles)) addClient(cid, roles);
  const queue = [...realmRoles];
  while (queue.length) {
    const role = queue.pop()!;
    if (realm.has(role)) continue;
    realm.add(role);
    const def = defs.get(role);
    if (!def) continue;
    queue.push(...def.realmComposites);
    for (const [cid, roles] of Object.entries(def.clientComposites))
      addClient(cid, roles);
  }
  return { realm, client };
}

function parseUser(
  u: Obj,
  defs: Map<string, RoleDef>,
  groups: Map<string, GroupDef>,
): RealmUser {
  const clientRoles: Record<string, string[]> = {};
  if (isObj(u.clientRoles)) {
    for (const [cid, roles] of Object.entries(u.clientRoles))
      clientRoles[cid] = asStrings(roles);
  }
  const groupNames = asStrings(u.groups);
  const realmRoles = asStrings(u.realmRoles);
  const via: string[] = [];

  const direct = expandRoles(realmRoles, clientRoles, defs);
  const allRealm = new Set(direct.realm);
  const allClient: Record<string, Set<string>> = { ...direct.client };
  for (const gname of groupNames) {
    const g = groups.get(gname) ?? groups.get(gname.replace(/^\//, ""));
    if (!g) continue;
    const expanded = expandRoles(g.realmRoles, g.clientRoles, defs);
    for (const r of expanded.realm) allRealm.add(r);
    for (const [cid, roles] of Object.entries(expanded.client)) {
      allClient[cid] ??= new Set();
      for (const r of roles) allClient[cid].add(r);
    }
  }

  if (allRealm.has("admin")) via.push("realm role admin");
  if (allRealm.has("realm-admin")) via.push("realm role realm-admin");
  const mgmt = allClient["realm-management"] ?? new Set<string>();
  for (const r of mgmt) {
    if (ADMIN_CLIENT_ROLES.has(r)) via.push(`realm-management role ${r}`);
  }
  // Note whether admin came only through a group, for the inventory trail.
  const directAdmin =
    direct.realm.has("admin") ||
    direct.realm.has("realm-admin") ||
    [...(direct.client["realm-management"] ?? [])].some((r) =>
      ADMIN_CLIENT_ROLES.has(r),
    );
  if (via.length && !directAdmin && groupNames.length)
    via.push(`via group ${groupNames.join(", ")}`);

  return {
    username: str(u.username, str(u.email, "(unnamed user)")),
    enabled: u.enabled !== false,
    realmRoles: [...allRealm].sort(),
    clientRoles: Object.fromEntries(
      Object.entries(allClient).map(([k, v]) => [k, [...v].sort()]),
    ),
    groups: groupNames,
    federatedProviders: asArray(u.federatedIdentities)
      .filter(isObj)
      .map((f) => str(f.identityProvider))
      .filter(Boolean),
    isAdmin: via.length > 0,
    adminVia: via,
  };
}

export function parseRealm(raw: Obj, source: string): Realm {
  const defs = parseRoleDefs(raw);
  const groups = parseGroups(raw);

  let idps: IdentityProvider[] | null = null;
  if ("identityProviders" in raw) {
    idps = asArray(raw.identityProviders)
      .filter(isObj)
      .map((p) => ({
        alias: str(p.alias, "(unnamed)"),
        providerId: str(p.providerId, "unknown"),
        enabled: p.enabled !== false,
        secretPresent: hasSecretValue(p.config),
      }));
  }

  let users: RealmUser[] | null = null;
  if ("users" in raw) {
    users = asArray(raw.users)
      .filter(isObj)
      .map((u) => parseUser(u, defs, groups));
  }

  const clients = asArray(raw.clients).filter(isObj);
  const clientSecretCount = clients.filter((c) =>
    isRealSecret(c.secret),
  ).length;
  const clientAttributeSecretCount = clients.reduce(
    (sum, c) => sum + countAttributeSecrets(c.attributes),
    0,
  );
  const userCredentialCount = countUserCredentials(raw.users);

  return {
    name: str(raw.realm, str(raw.id, "(unnamed realm)")),
    source,
    enabled: raw.enabled !== false,
    registrationAllowed: raw.registrationAllowed === true,
    identityProviders: idps,
    users,
    clientSecretCount,
    clientAttributeSecretCount,
    userCredentialCount,
  };
}

/** Parse one export document (any supported shape) into realms. */
export function parseExport(doc: unknown, source: string): Realm[] {
  if (Array.isArray(doc)) {
    return doc.filter(isObj).map((r) => parseRealm(r, source));
  }
  if (!isObj(doc))
    throw new Error(`${source}: expected a JSON object or array`);
  if (Array.isArray(doc.realms)) {
    return doc.realms.filter(isObj).map((r) => parseRealm(r, source));
  }
  if ("realm" in doc || "identityProviders" in doc || "clients" in doc) {
    return [parseRealm(doc, source)];
  }
  if (Array.isArray(doc.users)) {
    // Users-only export: brokering state is unknown for this realm.
    const realm = parseRealm(
      { realm: "(users-only export)", users: doc.users },
      source,
    );
    return [realm];
  }
  throw new Error(`${source}: not a recognizable Keycloak realm export`);
}
