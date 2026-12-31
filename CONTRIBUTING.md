# Contributing

Contributions should preserve ZoneSkein’s static, privacy-conscious, bounded design.

Unless the maintainers agree otherwise in writing, every contribution intentionally submitted
for inclusion in ZoneSkein is licensed under GNU AGPL-3.0-only on the same terms as the project.
By submitting it, you confirm that you have the right to do so. Do not copy code, tests, text,
fixtures, images, protocol vectors, or other material whose licence or provenance is unknown or
incompatible. ZoneSkein uses this inbound-equals-outbound approach rather than a separate
contributor licence agreement.

## Before proposing a change

- Keep protocol and transformation logic in `src/core`; React components should orchestrate and present typed results.
- Do not add authentication, analytics, advertising, telemetry, arbitrary fetch targets, bulk discovery, subdomain generation, or a general-purpose proxy.
- Use explicit result states and conservative conclusions. Incomplete evidence must remain partial, unknown, unsupported, or failed.
- Prefer mature dependencies with permissive licences. Document every added production dependency and its transitive runtime dependencies in `THIRD_PARTY_NOTICES.md`.
- Keep the deployed corresponding-source archive complete. Add every new production, build, configuration, asset, test, workflow, or function file to the sorted `SOURCE_FILES.json` inventory; undeclared entries inside its checked source directories fail the build.
- Never depend on live public DNS in deterministic tests.

## Development

```sh
npm install --global npm@12.2.3
npm --version
npm ci
npm audit signatures
npm audit --audit-level=high
npm run format:check
npm run lint
npm run check
npm test
npm run build
npm run test:a11y
npm run test:e2e
```

Add focused unit tests for parsers, protocol transformations, bounds, and negative cases. Use fixed seeds and bounded run counts for property tests so failures are reproducible. Browser tests should mock DNS-over-HTTPS and cover only critical workflows. The browser gate runs those workflows in Chromium, Firefox, WebKit, and a mobile Chromium viewport, plus a dedicated Chromium accessibility audit across every static route.

## Dependency updates

Dependabot auto-merge checks open updates after the browser suite passes and
again daily. It accepts a single signed Dependabot commit against `main`
that updates npm manifests or GitHub Actions pins, including major releases.
The required checks and branch rules still apply. Add the `do-not-merge`
label to hold an update. A manual run lists eligible pull requests without
merging unless you clear **List eligible updates without merging**.

## Protocol changes

For DNSSEC, SPF, DMARC, DKIM, CAA, wire parsing, or zone syntax changes:

1. cite the relevant standard in code review;
2. add deterministic test vectors or fixtures;
3. distinguish unsupported input from invalid input;
4. describe what evidence supports every user-facing conclusion;
5. update the current-state architecture or limitations documentation when behaviour changes.

## Commits

Keep each commit coherent and use an imperative subject that describes the completed increment. Add a detailed body explaining the user-visible outcome, important protocol or security boundaries, and why the change is safe. End with the exact verification commands or checks that passed. Do not mix unrelated formatting and protocol changes.
