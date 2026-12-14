# Collectors

The collector layer is implemented in `freedom_check.collectors`.

## Groups

- `SystemCollector`: OS release metadata, fixed `uname` and systemd inventory commands, fstab metadata, allowlisted kernel protection sysctls, package-manager identification, and (on ALT Linux p10 only) installed RPM version comparison against an explicit local ALTRepo security-advisory cache.
- `SecurityCollector`: account-count metadata, permissions metadata for selected critical paths, SSH daemon service/configuration metadata, nftables ruleset summary, separate `nftables.service` state metadata, SMB/Samba service and socket inventory, allowlisted daemon process names, standard SMB/NetBIOS listener ports, and bounded SUID/SGID inventory under `/usr/bin` and `/usr/sbin`.
- `NetworkCollector`: interface and route metadata, IP address and DNS configuration metadata, TCP/UDP listener summaries, established connection counts, listening process names, IPv6 configuration metadata, proxy-variable names, VPN-interface heuristics, and local service port labels.
- `PrivacyCollector`: home-directory metadata, environment variable **names only**, selected sensitive-path metadata, history-file metadata, autostart metadata, temporary-directory permissions, logging configuration metadata, allowlisted telemetry configuration presence, sanitized removable/remote mount inventories, and journald retention setting names only.

## P11 security collection details

- Active systemd services are requested with a fixed `systemctl list-units` command. Only unit name and load/active/sub states are retained; descriptions are discarded.
- Enabled systemd unit files are requested separately. Only unit name, state, and preset are retained.
- Firewall ruleset collection currently supports the nftables JSON interface only. It retains table and chain metadata (including hook and policy), plus an explicit `ruleset_state` (`present` or `empty`), not rule expressions, addresses, ports, or packet contents. A separate fixed `systemctl show` source records only the four allowlisted state fields for `nftables.service`; service state is not treated as proof of kernel ruleset state. Recognized permission-denied diagnostics are reduced to a sanitized `SOURCE_PERMISSION_DENIED` code; stderr is never retained in Evidence. An empty readable ruleset remains UNKNOWN rather than being treated as proof that the host is unprotected.
- SSH collection uses fixed systemd metadata requests for `sshd.service` and a bounded `list-unit-files` inventory restricted to `sshd.service`, `ssh.service`, and `dropbear.service`. It retains only allowlisted unit names/states, the four state fields for `sshd.service`, and lstat metadata for `/etc/ssh/sshd_config` (owner, mode, size, file type). It does not inspect arbitrary unit names, running process command lines, SSH configuration contents, included files, host keys, or effective daemon options. If the primary unit is absent but the alternative-unit inventory is unavailable, applicability remains UNKNOWN.
- Package collection identifies the local package-manager family from fixed OS metadata and executable metadata. On ALT Linux 10/p10, it reads a fresh owner-only cache created by the explicit freedom-check advisories refresh --branch p10 command, then runs a fixed read-only RPM inventory and compares installed RPM EVRs with the latest public ALTRepo ALT-PU package records containing vulnerability references. The audit path never contacts ALTRepo, refreshes APT indexes, or changes packages. The cache expires after seven days; missing, stale, malformed, unsupported-epoch, or unsupported-branch data remains UNKNOWN. Other distributions remain UNKNOWN until a verified advisory source is implemented.
- SUID/SGID inventory is limited to regular files below `/usr/bin` and `/usr/sbin`, on the current filesystem, with a 5-second Secure Runner timeout and bounded output.
- SMB inventory uses fixed `systemctl list-units` requests for all service and socket units, `ps -eo comm=` (process names only), and `ss -H -lntu` (standard SMB/NetBIOS listener ports only). It retains matching unit names/states, an allowlist of daemon names, and protocol/port pairs; process arguments, PIDs, and listener addresses are discarded. No network probe or Samba configuration/share read is performed.
- Kernel protection collection reads only seven fixed numeric `/proc/sys` values.

## P13 network collection details

All command sources use immutable Secure Runner entries with fixed absolute executable paths and fixed arguments. No shell, network probing, packet capture, DNS query, or connection attempt is performed.

| Evidence source | Fixed operation | Retained metadata |
|---|---|---|
| `ip-addresses` | `ip -brief address` | Interface name/state, address family and prefix length; literal IPv4/IPv6 addresses discarded |
| `ip-links` | `ip -json link show` | Interface name, flags, MTU, operational state, link type/kind; MAC addresses discarded |
| `routes` | `ip -json route show table all` | Destination, device, table, protocol, scope, type, metric; gateways and preferred source addresses discarded |
| `udp-listeners` | `ss -H -lun` | Protocol, port, address family, bind class; literal addresses discarded |
| `connections` | `ss -H -tun state established` | Protocol and address-family records only; local and remote endpoints discarded |
| `listener-processes` | `ss -H -lntup` | Protocol, local port, bind class, address family, process name; PID and literal addresses discarded |
| `ipv6-config` | `ip -6 -json address show` | Interface, address family, prefix length, scope; literal IPv6 addresses discarded |
| `proxy-metadata` | Environment-name inspection and `/etc/environment` stat | Names of proxy variables and file metadata only; proxy values/config contents never read |
| `vpn-interfaces` | `ip -json link show` | Candidate interface metadata based on fixed interface-name prefixes or link kind; explicitly heuristic |
| `local-services` | `ss -H -lntu` | Protocol, local port, bind class, address family, optional labels from a fixed well-known-port map |

- UDP and local-service collectors do not infer that a port is vulnerable merely because it is listening.
- Connection evidence is count-oriented; remote IPs and ports are intentionally not retained.
- Socket inventory and process mapping are separate signals. If process metadata is unavailable, the socket inventory remains `ok` and carries a `PROCESS_METADATA_UNAVAILABLE` warning; NW-008 remains `UNKNOWN` for incomplete process mapping.
- VPN detection is heuristic. No candidate does not prove that a VPN is absent; a candidate does not prove that a tunnel is connected.
- Proxy values may contain credentials or private endpoints and are never collected. Only allowlisted variable names are retained.
- IPv6 collection retains configuration metadata but not literal addresses.
- Local-service labels are a small static mapping for selected well-known ports, not service fingerprinting.

## P16 Privacy collection details

- `log-config` uses `lstat` metadata only for fixed journald/rsyslog configuration paths. It does not read configuration contents.
- `telemetry-metadata` checks only the existence/type/owner/mode metadata of five fixed, allowlisted NetworkManager, PackageKit, APT periodic, and fwupd paths. It does not establish whether telemetry is active.
- `removable-mounts` and `remote-mounts` use the fixed `findmnt -rn -o TARGET,FSTYPE` command. Mount targets are examined transiently and replaced with ordinal labels before Evidence is created; source/device identifiers are never retained.
- Removable-media detection is deliberately heuristic: only selected filesystem types under `/media`, `/run/media`, or `/mnt` are reported. It does not prove physical removability, device trust, or encryption.
- Remote-filesystem detection is limited to a fixed allowlist of NFS, CIFS/SMB, SSHFS, 9p, Ceph, and GlusterFS types. Unknown filesystem types are not classified as remote.
- `log-retention` reads only `/etc/systemd/journald.conf` under the existing 16 KiB cap and retains names of four allowlisted settings. Values, comments, unrelated directives, and raw lines are discarded. Journald drop-in files are not yet included.
- These collectors require no privilege escalation and perform no writes. Missing or incomplete evidence remains unavailable/partial and therefore yields UNKNOWN.

## Safety properties

- Each collector accepts a validated `CollectorContext` and checks `allowed_sources`.
- File paths and command IDs are application-defined constants; callers cannot supply paths, commands, or arguments.
- File reads use a strict 16 KiB cap, regular-file checks, no-follow checks, and UTF-8 replacement decoding.
- Symlink components are rejected. The remaining path-check/open race is a documented local-filesystem residual risk.
- No file contents are read from shell history, logs, private keys, credential stores, or sudo/SSH configuration.
- Environment variable values are never read or returned.
- Command output is obtained only through Secure Runner, remains in memory, and is bounded by its output limits. stderr is never returned as Evidence.
- Collectors return `Evidence` and `CollectorResult`; they do not create PASS/FAIL findings.
- Unsupported, missing, truncated, or inaccessible sources are represented as unavailable/partial evidence. Rule Engine must return UNKNOWN when evidence is insufficient.

## Current coverage limits

This remains a safe collection foundation, not a complete host scanner. Security-advisory update state remains unavailable even when a package manager is identified. Firewall collection supports nftables JSON only; iptables/firewalld backends are not yet supported. Telemetry and logging checks are limited to the fixed metadata-only allowlists documented above; they do not prove telemetry activity or effective retention. Network collection intentionally excludes literal interface IP addresses, route gateways, established-connection endpoints, MAC addresses, proxy values, and process IDs. IP JSON inventories exceeding their fixed 512-record cap are rejected rather than silently treated as complete.

No live desktop audit was run during P13. Network parser tests use fixture strings and mocked command results.


Established-connection parsing accepts both `ss` output with a State column and the established-state form where `ss` omits that column. Queue fields are validated before endpoint parsing; literal endpoints and ports are not retained.

## ALTRepo advisory cache

The explicit refresh command uses HTTPS with normal certificate verification against the ALTRepo find_erratas API. It filters published p10 package records to non-discarded errata with vulnerability references and writes a bounded JSON cache atomically under the user's XDG cache directory (directory mode 0700, file mode 0600). No network access occurs during an audit.
