# Examples (synthetic)

Both realm exports and the event log are synthetic: invented users, no real
secrets, documentation-range IP addresses. The secret-looking strings in
`exposed-realm.json` are fake on purpose, so you can watch brokerreach
report their presence without ever printing them.

```bash
node dist/cli.js scan examples/exposed-realm.json --version 26.8.2   # EXPOSED, exit 1
node dist/cli.js scan examples/clean-realm.json --version 26.8.3     # CONTAINED, exit 0
node dist/cli.js inventory examples/exposed-realm.json --version 26.8.2
node dist/cli.js explain shop examples/exposed-realm.json --version 26.8.2
node dist/cli.js hunt examples/events.jsonl --realms examples/exposed-realm.json
node dist/cli.js playbook --version 26.8.2 examples/exposed-realm.json
```
