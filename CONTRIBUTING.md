# Contributing

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <summary in the imperative, lower case, no period>

<body: what changed and why, wrapped at 72 columns>
```

| type | for |
|---|---|
| `feat` | a new capability for users |
| `fix` | a bug fix |
| `perf` | a performance improvement |
| `refactor` | code change that neither fixes a bug nor adds a feature |
| `test` | tests only (unit, e2e, fixtures) |
| `docs` | README, CONTRIBUTING, comments meant as docs |
| `build` | Makefile, Dockerfile, GoReleaser, dependencies |
| `ci` | GitHub Actions workflows |
| `chore` | anything else that doesn't touch shipped code |

Scopes are the command or package touched: `record`, `generate`,
`simulate`, `diff`, `cilium`, `agent`, `kube`, `ui`, `action`, `e2e`, `release`.

A breaking change adds `!` after the type/scope (`feat(record)!: ...`) and a
`BREAKING CHANGE:` footer explaining the migration.

Examples:

```
feat(record): add conntrack source for kube-proxy CNIs
fix(simulate): treat ipBlock as world-only on Cilium
test(e2e): check every hop of the demo chain
```

Release notes are generated from these: `feat`, `fix` and `perf` get their
own sections; `docs`, `test`, `ci`, `chore`, `style`, `refactor` and
`build` are left out.

## Before sending a change

```bash
make lint vuln test # golangci-lint, govulncheck, unit tests with -race
make example        # offline demo on the bundled recordings
make e2e            # kind cluster end to end (needs kind and docker)
```
