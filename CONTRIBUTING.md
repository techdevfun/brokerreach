# Contributing

Issues and pull requests are welcome. Keep the core properties intact:
zero runtime dependencies, fully offline, secret values are never read into
output, and unknown states report REVIEW instead of guessing safe.

```bash
npm ci
npm test
npm run lint
node scripts/preflight.js
```

New verdict or hunt rules need a unit test for the positive case and one
for the negative case. Example exports must stay synthetic.
