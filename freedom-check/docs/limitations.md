# Limitations

Freedom Check is an inspection aid, not a guarantee of system security.

It does not claim to:
- detect every malware family or compromise;
- prove that a system has never been breached;
- replace a penetration test, incident response, or endpoint detection platform;
- identify vulnerabilities solely from an open network port;
- infer a secure state when evidence is missing or inaccessible.

Platform tools may be unavailable, permissions may be insufficient, and configuration may differ across Linux distributions. Such cases must be represented as unknown or partial results rather than fabricated certainty.

## Package security advisory coverage

FW-002 currently supports only ALT Linux 10/p10 and requires a fresh local cache created by the explicit ALTRepo refresh command. Other ALT branches and distributions remain UNKNOWN. The mapping is based on public ALT-PU errata with vulnerability references and package versions exposed by ALTRepo; non-zero RPM epochs are not compared because the API package records do not expose an epoch field. A PASS is therefore bounded to public p10 records and packages whose EVRs can be compared safely.
