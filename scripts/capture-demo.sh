#!/usr/bin/env bash
# Capture a real transcript from live CLI runs against the synthetic
# examples in examples/. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do printf ' %s' "$arg" >> "$out"; done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# brokerreach 0.1.0 - which realms can a brokered login take over?" >> "$out"
echo "# fixtures are synthetic (examples/): invented users, fake secrets" >> "$out"
echo "" >> "$out"
run scan examples/exposed-realm.json --version 26.8.2
run inventory examples/exposed-realm.json --version 26.8.2
run hunt examples/events.jsonl --realms examples/exposed-realm.json
run scan examples/clean-realm.json --version 26.8.3
wc -l "$out"
