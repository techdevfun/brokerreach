/**
 * Version classification for CVE-2026-127227 (Keycloak identity brokering).
 *
 * Fixed releases named by the 15 Dec 2026 advisories:
 *   upstream Keycloak 26.8.3 (backports 26.6.10 and 26.4.19),
 *   Red Hat build of Keycloak 26.4.19, Red Hat Single Sign-On 7.6.15.
 * The full affected upstream range was not stated, so version lines with
 * no named fixed release classify as UNKNOWN, never as safe.
 */

export type VersionState = "patched" | "vulnerable" | "unknown";
export type ProductLine = "upstream" | "rhbk" | "rh-sso" | "unknown";

export interface VersionVerdict {
  raw: string | null;
  product: ProductLine;
  parsed: [number, number, number] | null;
  state: VersionState;
  fixedTarget: string;
  reason: string;
}

const FIXED: Record<string, [number, number, number]> = {
  "26.8": [26, 8, 3],
  "26.6": [26, 6, 10],
  "26.4": [26, 4, 19],
  "7.6": [7, 6, 15],
};

function cmp(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

export function parseVersion(raw: string): [number, number, number] | null {
  const m = raw.match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

export function detectProduct(
  raw: string,
  parsed: [number, number, number] | null,
): ProductLine {
  const s = raw.toLowerCase();
  if (/rh-?sso|single sign|rhsso/.test(s)) return "rh-sso";
  if (/rhbk|red hat build/.test(s)) return "rhbk";
  if (parsed && parsed[0] === 7 && parsed[1] === 6) return "rh-sso";
  if (parsed) return "upstream";
  return "unknown";
}

export function classifyVersion(
  rawInput: string | null | undefined,
): VersionVerdict {
  const raw = rawInput?.trim() ? rawInput.trim() : null;
  if (!raw) {
    return {
      raw: null,
      product: "unknown",
      parsed: null,
      state: "unknown",
      fixedTarget: "Keycloak 26.8.3 / Red Hat build 26.4.19 / RH SSO 7.6.15",
      reason:
        "no version declared; pass --version so the verdict can be decided",
    };
  }
  const parsed = parseVersion(raw);
  const product = detectProduct(raw, parsed);
  if (!parsed) {
    return {
      raw,
      product,
      parsed: null,
      state: "unknown",
      fixedTarget: "Keycloak 26.8.3 / Red Hat build 26.4.19 / RH SSO 7.6.15",
      reason: `could not parse a version number from "${raw}"`,
    };
  }
  const [major, minor] = parsed;
  const line = `${major}.${minor}`;
  const fixed = FIXED[line];

  if (product === "rh-sso" || line === "7.6") {
    const target = "RH SSO 7.6.15";
    if (line !== "7.6") {
      return {
        raw,
        product,
        parsed,
        state: "unknown",
        fixedTarget: target,
        reason: `RH SSO line ${line} has no fixed release named in the advisory`,
      };
    }
    const ok = cmp(parsed, FIXED["7.6"]!) >= 0;
    return {
      raw,
      product: "rh-sso",
      parsed,
      state: ok ? "patched" : "vulnerable",
      fixedTarget: target,
      reason: ok
        ? `${raw} is at or past the fixed ${target}`
        : `${raw} is before the fixed ${target}`,
    };
  }

  if (fixed) {
    const target =
      line === "26.8"
        ? "Keycloak 26.8.3"
        : line === "26.6"
          ? "Keycloak 26.6.10 (or move to 26.8.3)"
          : "Red Hat build of Keycloak 26.4.19 (or move to 26.8.3)";
    const ok = cmp(parsed, fixed) >= 0;
    return {
      raw,
      product,
      parsed,
      state: ok ? "patched" : "vulnerable",
      fixedTarget: target,
      reason: ok
        ? `${raw} is at or past the fixed release for the ${line} line`
        : `${raw} is before the fixed release for the ${line} line`,
    };
  }

  // Newer than the fixed upstream line: 26.9+, 27+ carry the fix forward.
  if (major > 26 || (major === 26 && minor > 8)) {
    return {
      raw,
      product,
      parsed,
      state: "patched",
      fixedTarget: "Keycloak 26.8.3",
      reason: `${raw} is newer than the fixed 26.8.3 line`,
    };
  }

  return {
    raw,
    product,
    parsed,
    state: "unknown",
    fixedTarget: "Keycloak 26.8.3 / Red Hat build 26.4.19 / RH SSO 7.6.15",
    reason:
      `the ${line} line has no fixed release named in the 15 Dec 2026 advisory; ` +
      "the full affected range was not stated, so this is UNKNOWN, not safe",
  };
}
