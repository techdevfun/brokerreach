#!/usr/bin/env node
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyze, exitCode } from "./analyze.js";
import { hunt, parseLogDetailed } from "./hunt.js";
import { parseExport, type Realm } from "./realm.js";
import {
  explainText,
  huntText,
  inventoryText,
  playbookText,
  scanJson,
  scanSarif,
  scanSummary,
  scanText,
} from "./report.js";
import { classifyVersion } from "./version.js";

const HELP = `brokerreach - which realms can a brokered login take over? (${"CVE-2026-127227"})

Usage:
  brokerreach scan <export.json|dir ...> [--version <v>] [--json]
      [--sarif <file>] [--summary <file>] [--fail-on exposed|review|never]
  brokerreach inventory <export.json|dir ...> [--version <v>] [--json]
  brokerreach explain <realm> <export.json|dir ...> [--version <v>]
  brokerreach hunt <events.json|events.jsonl> [--realms <export ...>] [--json]
  brokerreach playbook [--version <v>] [export.json|dir ...]
  brokerreach <command> --help

--realms takes every export path that follows it (files or directories,
repeatable). Hunt without --realms cannot check admin status or
federated links, so a broker login then reports REVIEW/UNKNOWN, never
a clean "no signs".
Version may also come from --version-file <file> or $BROKERREACH_VERSION.
Exit codes: 0 contained / no hunt hits, 1 exposed / hunt hits, 2 review
or an empty, broken or incomplete hunt log (under the default
--fail-on review; explain exits on the explained realm's own verdict).
Offline: reads only files you pass,
never reads secret values, never calls the network.
`;

interface Args {
  positional: string[];
  version?: string;
  versionFile?: string;
  realms: string[];
  json: boolean;
  sarif?: string;
  summary?: string;
  failOn: "exposed" | "review" | "never";
}

function parseArgs(argv: string[]): Args {
  const args: Args = {
    positional: [],
    realms: [],
    json: false,
    failOn: "review",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const next = (): string => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === "--version") args.version = next();
    else if (a === "--version-file") args.versionFile = next();
    else if (a === "--realms") {
      // HELP documents [--realms <export ...>]: take every following
      // non-flag path, so no export file is silently dropped into the
      // positional list. Repeatable; directories expand in loadRealms.
      let taken = 0;
      while (i + 1 < argv.length && !argv[i + 1]!.startsWith("--")) {
        args.realms.push(argv[++i]!);
        taken++;
      }
      if (!taken)
        throw new Error("--realms needs at least one export path after it");
    } else if (a === "--sarif") args.sarif = next();
    else if (a === "--summary") args.summary = next();
    else if (a === "--json") args.json = true;
    else if (a === "--fail-on") {
      const v = next();
      if (v !== "exposed" && v !== "review" && v !== "never") {
        throw new Error(
          `--fail-on must be exposed, review or never (got "${v}")`,
        );
      }
      args.failOn = v;
    } else if (a.startsWith("--")) throw new Error(`unknown flag ${a}`);
    else args.positional.push(a);
  }
  return args;
}

function expandPaths(paths: string[]): string[] {
  const files: string[] = [];
  for (const p of paths) {
    let st;
    try {
      st = statSync(p);
    } catch (err) {
      throw new Error(
        `cannot read realm export "${p}": ${(err as Error).message}`,
        { cause: err },
      );
    }
    if (st.isDirectory()) {
      for (const name of readdirSync(p).sort()) {
        if (name.endsWith(".json")) files.push(join(p, name));
      }
    } else files.push(p);
  }
  return files;
}

function loadRealms(paths: string[]): Realm[] {
  if (!paths.length)
    throw new Error("pass at least one realm export file or directory");
  const realms: Realm[] = [];
  for (const file of expandPaths(paths)) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (err) {
      throw new Error(
        `cannot read realm export "${file}": ${(err as Error).message}`,
        { cause: err },
      );
    }
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch (err) {
      throw new Error(`${file}: invalid JSON (${(err as Error).message})`, {
        cause: err,
      });
    }
    realms.push(...parseExport(doc, file));
  }
  if (!realms.length)
    throw new Error("no realms found in the supplied exports");
  return realms;
}

function resolveVersion(args: Args): string | undefined {
  if (args.version) return args.version;
  if (args.versionFile)
    return readFileSync(args.versionFile, "utf8").trim().split(/\s+/)[0];
  return process.env.BROKERREACH_VERSION || undefined;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (
    !command ||
    command === "--help" ||
    command === "-h" ||
    command === "help"
  ) {
    process.stdout.write(HELP);
    return command ? 0 : 2;
  }
  // --help / -h anywhere after a command prints help and exits 0
  // (hunt --help included), instead of "unknown flag".
  if (rest.includes("--help") || rest.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  const args = parseArgs(rest);
  const version = classifyVersion(resolveVersion(args));

  if (command === "scan" || command === "inventory" || command === "explain") {
    let realmName = "";
    let paths = args.positional;
    if (command === "explain") {
      realmName = paths[0] ?? "";
      paths = paths.slice(1);
      if (!realmName) throw new Error("explain needs a realm name first");
    }
    const result = analyze(loadRealms(paths), version);
    if (command === "scan") {
      if (args.sarif) writeFileSync(args.sarif, scanSarif(result));
      if (args.summary) writeFileSync(args.summary, scanSummary(result));
      process.stdout.write(args.json ? scanJson(result) : scanText(result));
      return exitCode(result.verdict, args.failOn);
    }
    if (command === "inventory") {
      process.stdout.write(
        args.json ? scanJson(result) : inventoryText(result),
      );
      return 0;
    }
    const text = explainText(result, realmName);
    const explained = result.realms.find((r) => r.realm.name === realmName);
    if (!text || !explained) {
      throw new Error(
        `realm "${realmName}" not found; have: ${result.realms.map((r) => r.realm.name).join(", ")}`,
      );
    }
    process.stdout.write(text);
    // Exit on the explained realm's own verdict, not the worst realm
    // in the file.
    return exitCode(explained.verdict, args.failOn);
  }

  if (command === "hunt") {
    const logPath = args.positional[0];
    if (!logPath) throw new Error("hunt needs an events file (JSON or JSONL)");
    if (args.positional.length > 1)
      throw new Error(
        `hunt takes one events file; unexpected extra argument(s): ` +
          `${args.positional.slice(1).join(", ")} ` +
          "(realm exports belong after --realms)",
      );
    let logText: string;
    try {
      logText = readFileSync(logPath, "utf8");
    } catch (err) {
      throw new Error(
        `cannot read events file "${logPath}": ${(err as Error).message}`,
        { cause: err },
      );
    }
    const { events, diagnostics } = parseLogDetailed(logText);
    const realms = args.realms.length ? loadRealms(args.realms) : [];
    const findings = hunt(events, realms, diagnostics);
    if (args.json) {
      process.stdout.write(
        JSON.stringify(
          {
            tool: "brokerreach",
            events: events.length,
            diagnostics,
            result: findings.some((f) => f.level === "exposed")
              ? "HITS"
              : findings.length
                ? "REVIEW"
                : "NO_SIGNS",
            findings,
          },
          null,
          2,
        ) + "\n",
      );
    } else {
      process.stdout.write(huntText(findings, events.length, diagnostics));
    }
    return findings.some((f) => f.level === "exposed")
      ? 1
      : findings.length
        ? 2
        : 0;
  }

  if (command === "playbook") {
    const result = args.positional.length
      ? analyze(loadRealms(args.positional), version)
      : undefined;
    process.stdout.write(playbookText(version, result));
    return 0;
  }

  throw new Error(`unknown command "${command}" (try --help)`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  console.error(`brokerreach: ${(err as Error).message}`);
  process.exitCode = 2;
}
