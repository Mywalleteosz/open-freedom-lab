# Rule Evaluator Catalog

Implementation is in `freedom_check/rule_evaluators.py`. Evaluators are pure functions: they receive validated Evidence and do not import collector, runner, filesystem, networking, or storage APIs.

## Current coverage

All 37 catalog rules have evidence-bound evaluator functions. No rule uses an UNKNOWN-only placeholder. Privacy collectors provide metadata-only evidence for PR-006, PR-007, PR-010, PR-011, and PR-012. FW-002 supports ALT Linux 10/p10 when a fresh local ALTRepo advisory cache is present; other branches and distributions remain UNKNOWN.

### Security — evaluator predicates

| Rule | Predicate | Operational limitation |
|---|---|---|
| FW-001 | OS identity metadata present | Identity only |
| FW-002 | Installed ALT Linux p10 RPM EVRs are compared with the latest public ALTRepo package errata containing vulnerability references | Requires explicit cache refresh no older than seven days; only p10 is supported; non-zero package epochs remain UNKNOWN |
| FW-003 | Active systemd service inventory is structurally valid | Inventory only; does not decide whether a service is necessary or safe |
| FW-004 | Enabled systemd unit-file inventory is structurally valid | Inventory only; does not decide whether a service should be enabled |
| FW-005 | All identified nftables input filter base chains have drop/reject policy | nftables only; rule expressions and alternative firewall backends are not inspected; non-default-deny remains UNKNOWN |
| FW-006 | UID 0 account count | passwd metadata only |
| FW-007 | Main sudoers file owner and basic mode | Included files and contents not inspected |
| FW-008 | Critical account-file owner and selected mode bits | Group-readable shadow files remain UNKNOWN without group ownership evidence |
| FW-009 | SSH daemon config file owner and write bits | Directives and effective settings not inspected |
| FW-010 | Bounded SUID/SGID inventory for writable privileged files and non-root-owned SUID files | Only regular files below /usr/bin and /usr/sbin |
| FW-011 | Mounted-filesystem inventory availability | Inventory only |
| FW-012 | Seven allowlisted kernel sysctl values against desktop baseline | Kernel/distribution-specific policy may require review |
| FW-013 | Confirms fixed SMB-related systemd service/socket inventory, known daemon process names, and standard SMB/NetBIOS listener ports contain no active server signal | Does not inspect Samba configuration/shares, unknown daemon names, non-standard ports, or remote network exposure |

Security contains 13 rules (FW-001–FW-013). Network and Privacy each contain 12 rules.

### Network — evaluator predicates

| Rule | Predicate | Operational limitation |
|---|---|---|
| NW-001 | Network interface metadata structure | Inventory only; no link trust or exposure verdict |
| NW-002 | Sanitized IP family/prefix inventory | Literal addresses discarded; reachability not assessed |
| NW-003 | Routing table metadata structure | Gateway/preferred-source addresses discarded; route correctness not assessed |
| NW-004 | Resolver nameserver directive presence | Does not test resolver reachability or DNS integrity |
| NW-005 | TCP listener inventory format | Inventory only; no per-socket vulnerability verdict |
| NW-006 | UDP listener metadata structure | Listener presence is not itself a vulnerability |
| NW-007 | Established connection metadata structure | Endpoints and process IDs discarded; peer legitimacy not assessed |
| NW-008 | Listening socket/process-name metadata | Process IDs discarded; executable integrity and privileges not assessed |
| NW-009 | IPv6 interface/address-family metadata | Literal IPv6 addresses discarded; does not prove global IPv6 disablement |
| NW-010 | Proxy variable names and collection mode | Values are not collected; empty names do not prove proxy absence |
| NW-011 | VPN interface name/type heuristic | Heuristic only; no candidate does not prove VPN absence |
| NW-012 | Local listening service metadata | Only fixed common ports are labeled; listener presence is not a vulnerability |

### Privacy — evaluator predicates

| Rule | Predicate | Operational limitation |
|---|---|---|
| PR-001 | Home-directory metadata availability | Metadata only |
| PR-002 | Home-directory group/other permission bits | Does not inspect home contents |
| PR-003 | Environment variable names-only collection | Values are never collected |
| PR-004 | Discovered SSH/GnuPG directory permissions | Directory metadata only |
| PR-005 | Discovered shell-history file permissions | History contents are never read |
| PR-006 | System log configuration file metadata | Does not read configuration contents or destinations |
| PR-007 | Allowlisted telemetry configuration inventory | Presence does not prove active telemetry |
| PR-008 | XDG autostart directory permissions | Does not inspect entry contents or targets |
| PR-009 | /tmp and /var/tmp ownership and sticky-bit policy | Metadata only |
| PR-010 | Removable-media mount metadata | Does not assess device trust or encryption |
| PR-011 | Remote-filesystem mount metadata | Does not inspect hosts, shares, credentials, or contents |
| PR-012 | Allowlisted log-retention setting names | Values and log contents are not collected |

### Operational coverage limits

- FW-002 is evaluated on ALT Linux 10/p10 only when a fresh, validated ALTRepo cache exists. The audit compares installed RPM versions with latest known package versions from public ALT-PU errata containing vulnerability references. Explicit cache refresh is the only network operation; normal audits read local cache data only. Other branches, stale/missing caches, malformed inventories, and non-zero package epochs that cannot be compared remain UNKNOWN.
- PR-006, PR-007, PR-010, PR-011, and PR-012 have operational metadata-only collectors. Their conclusions are limited to the documented fixed allowlists and heuristics.
- No catalog rule uses the generic UNKNOWN-only placeholder evaluator.
- No evaluator proves the absence of compromise or vulnerabilities.
- No live desktop audit was run for this packaging verification.

## Policy notes

- Missing, partial, unavailable, timed-out, truncated, malformed, or ambiguous evidence never becomes PASS.
- FW-003/FW-004 PASS means the bounded systemd inventory was collected and parsed; it is not a service-hardening verdict.
- FW-005 PASS is limited to the nftables input-chain default policy. Accept policy, missing input chain, or mixed policies remain UNKNOWN; another firewall backend may be active.
- FW-010 FAIL is limited to direct metadata evidence of group/other-writable SUID/SGID files or non-root-owned SUID files. The inventory does not cover the whole filesystem.
- FW-012 uses a documented desktop baseline: ASLR >=2; kptr_restrict, dmesg_restrict, ptrace_scope, protected_hardlinks, protected_symlinks, and unprivileged_bpf_disabled >=1. Missing keys produce UNKNOWN.
- FW-013 requires complete fixed systemd service/socket inventories, an allowlist-based process-name inventory, and a local listener inventory. Any detected active SMB-related unit, known daemon process, or standard SMB/NetBIOS listener yields UNKNOWN for review. PASS means no such signal was found in those bounded inventories; custom daemon names, non-standard ports, Samba configuration/shares, and remote exposure remain outside scope.
- FW-002 expects ALT Linux 10/p10 manager metadata, a fresh local ALTRepo cache, a complete installed RPM inventory, and consistent package/version evidence. A known installed package below its security-fixed EVR yields FAIL; no known outdated package yields PASS only when every matched package comparison is supported. Cache refresh is explicit and HTTPS-verified; no APT index refresh, package installation, or upgrade is performed by the audit.
- Network inventory evaluators intentionally do not classify open ports, routes, interfaces, or active connections as vulnerabilities by themselves.
- NW-006, NW-007, and NW-012 accept a structurally valid empty inventory as PASS; NW-001, NW-003, and NW-009 require at least one interface/route record.
- NW-010 inspects proxy variable names only; it does not inspect values or parse desktop/application-specific proxy configuration.
- NW-011 is a name/type heuristic and cannot reliably identify every VPN implementation.
- PR-006 requires complete metadata records for a fixed allowlist of journald/rsyslog configuration paths; configuration contents are not read.
- PR-007 requires a complete, unique, metadata-only inventory of telemetry source labels; configuration contents are not read and presence does not prove active telemetry.
- PR-010 and PR-011 require complete mount inventories with sanitized labels and filesystem types; source/device identifiers are excluded.
- PR-012 checks only allowlisted journald retention setting names and source availability, not setting values or actual retention.
