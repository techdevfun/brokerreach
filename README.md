# brokerreach

Which of your Keycloak realms can a brokered login take over, realm admin
included? brokerreach answers from realm exports and your declared version,
offline, and gates CI on the answer.

![brokerreach demo](demo/brokerreach-demo.gif)

## The incident this is built for

On 15 December 2026 Red Hat published CVE-2026-127227 (CVSS 3.1 9.6,
CWE-841): Keycloak identity brokering records in the authentication session
that a broker login flow finished, without recording who completed it. An
attacker with a valid brokered account can switch the active user in the
session and sign in as any local user, including a realm administrator,
without the victim's password or MFA. Fixes shipped the same day in Keycloak
26.8.3, Red Hat build of Keycloak 26.4.19 and Red Hat Single Sign-On 7.6.15
(upstream backports 26.6.10 and 26.4.19 are also named). Red Hat lists no
mitigation that meets its criteria. No exploitation had been reported and the
CVE was not in CISA KEV as of 17 December 2026; the full affected upstream
range was not stated.

A version scanner tells you the image is old. It does not tell you which
realms have brokering on, which users and admins sit behind that door, or
whether your logs already show an admin arriving through a broker. That
reachability question is the whole of this tool.

## What it does

| Command | Question it answers |
|---|---|
| `scan` | EXPOSED, REVIEW or CONTAINED per realm, with a CI gate (exit 0/1/2, JSON, SARIF, markdown summary) |
| `inventory` | realm -> enabled IdP -> reachable users, realm admins marked (including via groups and composite roles) |
| `explain <realm>` | the exact broker-to-admin path for one realm |
| `hunt` | admin logins via a broker, sessions that switch username, broker logins with no federated link, in event exports you supply |
| `playbook` | the first hour: patch target for your product line, shrink the broker path, hunt, rotate |

Verdict rules are deliberately strict. Broker on plus a version before the
fixed release is EXPOSED. Broker on plus an undeclared, unparseable or
unlisted version line is REVIEW, never assumed safe. A partial export with
no `identityProviders` field is REVIEW, because it cannot prove brokering is
off. Broker off on a patched version is CONTAINED.

## Install (from source)

The npm package is not published yet, so install from source:

```bash
git clone https://github.com/techdevfun/brokerreach.git
cd brokerreach
npm ci && npm run build
```

Node 20 or newer. Zero runtime dependencies.

## Use it

Export a realm (admin console: Realm settings -> Action -> Partial export,
with identity providers and users included; or `kc.sh export`), then:

```bash
node dist/cli.js scan realm-export.json --version 26.8.2
node dist/cli.js inventory realm-export.json --version 26.8.2
node dist/cli.js explain shop realm-export.json --version 26.8.2
node dist/cli.js hunt events.jsonl --realms realm-export.json other-realm.json
node dist/cli.js playbook --version 26.8.2 realm-export.json
```

Try it on the synthetic examples first; they need no Keycloak at all:

```bash
node dist/cli.js scan examples/exposed-realm.json --version 26.8.2  # EXPOSED, exit 1
node dist/cli.js scan examples/clean-realm.json --version 26.8.3    # CONTAINED, exit 0
```

Version can also come from `--version-file <file>` or `$BROKERREACH_VERSION`.
`--fail-on exposed|review|never` sets the gate; the default is `review`, so
an unconfirmed version fails the job instead of passing quietly. `--json`,
`--sarif <file>` and `--summary <file>` produce machine and PR-ready output.

## GitHub Action

```yaml
name: keycloak-broker-gate
on: [pull_request]
permissions:
  contents: read
jobs:
  brokerreach:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/brokerreach@v0.1.0
        with:
          path: keycloak/realm-export.json
          version: 26.8.3
          fail-on: review
```

The action writes a markdown table to the step summary and can emit SARIF
for code scanning via the `sarif` input.

## Where the alternatives are stronger

Trivy and Grype cover every package in your image against a live
vulnerability database; brokerreach knows one CVE's reachability and nothing
about the rest of your image, so keep them. Commercial Keycloak audits
(Phase Two, diva-e/First8) go far wider on compliance and configuration, and
the Keycloak admin console remains the live source of truth. brokerreach is
the narrow, offline, zero-dependency layer that connects brokering, version,
reachable admins and log signs into one gate you can run today. It is also
installed from source for now, which is more friction than a published
package or binary.

## Honest limits

- It reads only exports and logs you hand it. It never connects to Keycloak,
  so it cannot verify the version actually running, custom authenticators, or
  realms you did not export.
- The declared version is taken on trust. Lines with no fixed release named
  in the advisory (for example 25.x, 26.7.x, or newer lines such as 26.9.x
  and 27.x) report UNKNOWN/REVIEW, never a guessed "patched".
- Partial exports degrade honestly: no `users` field means reachable users
  cannot be counted; no `identityProviders` field means brokering is unknown.
  A realm with `enabled: false` cannot accept logins, so it is capped at
  REVIEW instead of EXPOSED, with the re-enable risk stated.
- Secret values in an export are never printed, only counted: identity
  provider config secrets, client secrets, sensitive client attributes
  (such as `apiKey`) and user credential material. The export file itself
  should still be treated as a credential.
- Hunt sees only the log data supplied, in Keycloak event/admin-event shape,
  and scopes admin and federated-link checks to each event's own realm. An
  empty, broken or incomplete log reports REVIEW/UNKNOWN with the count of
  unparseable lines, never a clean "no signs". `--realms` takes every export
  path after it; hunt without `--realms` cannot run the admin/link checks,
  so any broker login then reports REVIEW/UNKNOWN ("realm exports not
  supplied, admin/link checks not run"), never NO_SIGNS. No hits in an
  export is not proof of no abuse on the server.

## Roadmap

- Publish to npm once the release channel is ready.
- Optional live check against the Admin REST API with a read-only service
  account, kept separate from the offline core.
- More identity-brokering advisories as they land, same reachability model.

## License

MIT. See [LICENSE](LICENSE).
