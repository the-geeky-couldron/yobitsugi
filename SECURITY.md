# Security policy

## Reporting a vulnerability

Report it privately through
[GitHub security advisories](https://github.com/the-geeky-couldron/yobitsugi/security/advisories/new).
Please don't open a public issue. Include the version (`yobitsugi version`), what
an attacker could do, and the steps to reproduce it.

Fixes are released for the latest version only.

## What counts

yobitsugi runs on repositories it doesn't trust, so these are vulnerabilities:

- a scanned repository making yobitsugi run a command, or write outside the workspace;
- a secret found by a scan ending up unredacted in the workspace or a report;
- content from a scanned repository running as script in the HTML report;
- a download being used without passing its checksum.

A scanner missing an issue, or reporting a false one, is an ordinary bug.

Two limits to know about. Some scanners build the project they scan (govulncheck
and gosec load Go packages), so scan code you don't trust at all in a
container. And findings quote the scanned code, which an AI assistant then reads:
the runbook tells it to treat that text as data, but review each fix before you
approve it.

## Verifying a release

Releases from 1.1.0 on have build provenance:

```bash
gh attestation verify yobitsugi-*.whl --repo the-geeky-couldron/yobitsugi
```
