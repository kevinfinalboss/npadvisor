# Security policy

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through
[GitHub's private vulnerability reporting](https://github.com/kevinfinalboss/npadvisor/security/advisories/new)
with the affected version (`npadvisor --version`), what an attacker can do,
and how to reproduce it.

You'll get an acknowledgement within a few days. Fixes are released as a
new patch version, and the advisory is published once a fix is available.

## Supported versions

Only the latest release gets security fixes.

## What is in scope

npadvisor is a CLI that reads cluster state and writes YAML. The parts with
the most security weight are:

- **The conntrack agent** (`record --source conntrack`): a temporary
  DaemonSet with `hostNetwork` and `CAP_NET_ADMIN` in an `npadvisor-*`
  namespace. Anything that lets it do more than read the node's connection
  tracking table, outlive the recording, or run an image other than the one
  requested is a vulnerability.
- **Generated and suggested policies** (`generate`, `diff --fix-output`):
  output that allows more traffic than what was recorded, or a simulator
  verdict of "allowed" for traffic the CNI would block (or the reverse),
  is a correctness bug with security impact. Please report those too.
- **Release artifacts**: binaries, checksums and the signed image at
  `ghcr.io/kevinfinalboss/npadvisor`.

## Verifying releases

Images are signed with keyless cosign (see the README's Install section),
and every release ships `checksums.txt` and SBOMs for the archives.
