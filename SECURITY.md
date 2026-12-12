# Security policy

## Status

emls is pre-release and has **not been audited**. Until it has had an
external security review and a release says otherwise, do not rely on it
to protect real users.

The threat model, [`docs/threat-model.md`](docs/threat-model.md), says
what emls defends against, what it assumes of the caller, and its known
limitations.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub’s private vulnerability
reporting:

<https://github.com/MarkAtwood/crate-emls/security/advisories/new>

**Do not open a public issue for security bugs.**

Please include:

- the affected crate or crates and the commit or version;
- what an attacker can do, and what they need (a member’s keys, a
  position on the delivery path, a malicious delivery service, …);
- a reproduction: a test, a message sequence, or the inputs that trigger
  it;
- the RFC 9420 or draft section involved, if the bug is a protocol
  deviation.

## What happens next

- We acknowledge a report within 7 days.
- We confirm or dispute it, and agree on a severity with the reporter.
- We prepare a fix and a regression test in a private advisory, and
  coordinate a disclosure date with the reporter, normally within 90 days
  of the report, sooner when a fix is ready.
- The advisory credits the reporter unless they ask not to be named.

If a report concerns another MLS implementation as well, for example a
shared reading of the specification, we coordinate with that project’s
maintainers before disclosure.

## Scope

In scope: the crates in this repository’s `crates/` directory, including
the RustCrypto backend and the driver.

Out of scope, but welcome as ordinary issues: the test harnesses under
`interop/` and `bench/`, and bugs in other implementations found through
them (report those to their projects).

Protocol weaknesses that RFC 9420 itself has, rather than emls’s
implementation of it, belong with the IETF MLS working group.

## Supported versions

There is no release yet. Fixes go to the main branch.
