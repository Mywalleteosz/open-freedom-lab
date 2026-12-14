"""Read-only, bounded collectors for the Linux desktop profile.

Collectors return sanitized Evidence only. They never evaluate rules, invoke a
shell, elevate privileges, or perform network operations.
"""
import json
import os
import stat
import time
from datetime import datetime, timezone
from typing import Dict, Iterable, Optional, Tuple

from .contracts import CollectorContext, CollectorResult, CollectorStatus, Evidence
from .secure_runner import SecureRunner
from .advisory_cache import compare_evr, load_advisory_cache


MAX_SOURCE_BYTES = 16 * 1024
MAX_EVIDENCE_ITEMS = 500
MAX_EVIDENCE_BYTES = 64 * 1024


def _now():
    return datetime.now(timezone.utc).isoformat()


def _evidence_id(audit_id, source_id):
    return "{}:{}".format(audit_id, source_id)


def _status_from_runner(status):
    return {
        "ok": CollectorStatus.OK,
        "unavailable": CollectorStatus.UNAVAILABLE,
        "timeout": CollectorStatus.TIMEOUT,
        "limit_exceeded": CollectorStatus.LIMIT_EXCEEDED,
    }.get(status, CollectorStatus.ERROR)


def _has_symlink_component(path):
    """Reject symlinks in every existing component of a fixed absolute path."""
    if not os.path.isabs(path):
        return True
    current = os.path.sep
    for part in path.split(os.path.sep):
        if not part:
            continue
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return False
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            return True
    return False


def _safe_stat(path):
    """lstat a fixed path after rejecting symlinks in its path components."""
    if _has_symlink_component(path):
        return None, "SYMLINK_REJECTED"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, "SOURCE_NOT_FOUND"
    except PermissionError:
        return None, "SOURCE_PERMISSION_DENIED"
    except OSError:
        return None, "SOURCE_INVALID"
    if stat.S_ISLNK(info.st_mode):
        return None, "SYMLINK_REJECTED"
    return info, None


def _read_fixed_file(path, max_bytes=MAX_SOURCE_BYTES):
    """Read one fixed regular file with no-follow checks and a strict byte cap."""
    if _has_symlink_component(path):
        return None, "SYMLINK_REJECTED"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = None
    try:
        fd = os.open(path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None, "SOURCE_INVALID"
        if info.st_size > max_bytes:
            return None, "OUTPUT_LIMIT_EXCEEDED"
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            return None, "OUTPUT_LIMIT_EXCEEDED"
        return raw.decode("utf-8", "replace"), None
    except FileNotFoundError:
        return None, "SOURCE_NOT_FOUND"
    except PermissionError:
        return None, "SOURCE_PERMISSION_DENIED"
    except OSError:
        return None, "SOURCE_INVALID"
    finally:
        if fd is not None:
            os.close(fd)


def _parse_rpm_inventory(output):
    """Parse a bounded RPM query; retain package metadata only in memory."""
    packages = {}
    lines = output.splitlines()
    if not lines or len(lines) > 20000:
        return None
    for line in lines:
        fields = line.split("\t")
        if len(fields) != 4:
            return None
        name, epoch_text, version, release = fields
        if (not name or len(name) > 128
                or not all(char.isalnum() or char in "._+:-" for char in name)
                or not version or len(version) > 256
                or not all(char.isalnum() or char in "._+~^-" for char in version)
                or not release or len(release) > 256
                or not all(char.isalnum() or char in "._+~^-" for char in release)):
            return None
        try:
            epoch = 0 if epoch_text in ("", "(none)", "(null)") else int(epoch_text)
        except ValueError:
            return None
        if epoch < 0:
            return None
        packages.setdefault(name, []).append((epoch, version, release))
    return packages


def _evaluate_altlinux_security_updates(installed, cache):
    fixes = {item["name"]: item for item in cache["packages"]}
    pending = []
    ambiguous = set()
    for name, fixed in fixes.items():
        installed_versions = installed.get(name)
        if not installed_versions:
            continue
        for epoch, version, release in installed_versions:
            if epoch != 0:
                ambiguous.add(name)
                continue
            if compare_evr(
                (epoch, version, release),
                (fixed["epoch"], fixed["version"], fixed["release"]),
            ) < 0:
                pending.append({
                    "name": name,
                    "installed_version": version,
                    "installed_release": release,
                    "fixed_version": fixed["version"],
                    "fixed_release": fixed["release"],
                    "errata_id": fixed["errata_id"],
                    "vulnerability_count": fixed["vulnerability_count"],
                })
                break
    return sorted(pending, key=lambda item: item["name"]), sorted(ambiguous)


def _parse_os_release(raw):
    result = {}
    allowed = {"NAME", "ID", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME"}
    for line in raw.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in allowed:
            result[key] = value.strip().strip('"').strip("'")[:256]
    return result


def _parse_resolv_conf(raw):
    entries = []
    for line in raw.splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[0] in ("nameserver", "search", "domain"):
            entries.append({"directive": fields[0], "value": fields[1][:128]})
    return {"entries": entries[:32]}


def _parse_fstab_metadata(raw):
    rows = []
    for line in raw.splitlines():
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 4:
            rows.append({"mountpoint": fields[1][:256], "filesystem": fields[2][:64],
                         "options": fields[3][:256]})
        if len(rows) >= 128:
            break
    return {"mounts": rows}


def _parse_passwd_metadata(raw):
    total = 0
    uid_zero = 0
    interactive_shells = 0
    for line in raw.splitlines()[:2048]:
        fields = line.split(":")
        if len(fields) != 7:
            continue
        try:
            uid = int(fields[2])
        except ValueError:
            continue
        total += 1
        if uid == 0:
            uid_zero += 1
        if fields[6] and fields[6] not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
            interactive_shells += 1
    return {"account_count": total, "uid_zero_count": uid_zero,
            "interactive_shell_count": interactive_shells}


# Each source is a fixed application-owned definition. A None definition means
# the source is deliberately unsupported in this stage and becomes UNAVAILABLE.
FILE_SOURCES = {
    "os-release": ("/etc/os-release", _parse_os_release),
    "dns-config": ("/etc/resolv.conf", _parse_resolv_conf),
    "fstab-metadata": ("/etc/fstab", _parse_fstab_metadata),
    "passwd-metadata": ("/etc/passwd", _parse_passwd_metadata),
}
METADATA_SOURCES = {
    "sudo-metadata": ("/etc/sudoers",),
    "critical-permissions": ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"),
    "history-metadata": (".bash_history", ".zsh_history"),
    "sensitive-file-metadata": (".ssh", ".gnupg", ".config"),
    "autostart-metadata": (".config/autostart",),
}
COMMAND_SOURCES = {
    "system-uname": "system.uname",
    "ip-addresses": "network.ip_addresses",
    "ip-links": "network.ip_links",
    "routes": "network.routes",
    "tcp-listeners": "network.tcp_listeners",
    "udp-listeners": "network.udp_listeners",
    "connections": "network.connections",
    "listener-processes": "network.listener_processes",
    "ipv6-config": "network.ipv6",
    "vpn-interfaces": "network.vpn_interfaces",
    "local-services": "network.local_services",
    "mounts": "system.mounts",
    "systemd-active": "systemd.active_services",
    "systemd-enabled": "systemd.enabled_services",
    "firewall-state": "security.nft_ruleset",
    "firewall-service-state": "systemd.nftables_state",
    "suid-sgid": "security.suid_sgid",
    "removable-mounts": "privacy.mount_inventory",
    "remote-mounts": "privacy.mount_inventory",
}

KERNEL_PROTECTION_FILES = {
    "randomize_va_space": "/proc/sys/kernel/randomize_va_space",
    "kptr_restrict": "/proc/sys/kernel/kptr_restrict",
    "dmesg_restrict": "/proc/sys/kernel/dmesg_restrict",
    "ptrace_scope": "/proc/sys/kernel/yama/ptrace_scope",
    "protected_hardlinks": "/proc/sys/fs/protected_hardlinks",
    "protected_symlinks": "/proc/sys/fs/protected_symlinks",
    "unprivileged_bpf_disabled": "/proc/sys/kernel/unprivileged_bpf_disabled",
}


def _parse_systemd_units(output, enabled=False):
    rows = []
    for line in output.splitlines()[:512]:
        fields = line.split()
        if len(fields) < 3:
            continue
        row = {"unit": fields[0][:256]}
        if enabled:
            row.update({"state": fields[1][:32], "preset": fields[2][:32]})
        else:
            if len(fields) < 4:
                continue
            row.update({
                "load": fields[1][:32], "active": fields[2][:32],
                "sub": fields[3][:32],
            })
        rows.append(row)
    return {"units": rows, "count": len(rows)}


def _parse_suid_sgid(output):
    rows = []
    malformed = 0
    for line in output.splitlines():
        fields = line.split(" ", 3)
        if len(fields) != 4:
            malformed += 1
            continue
        mode_text, uid_text, gid_text, path = fields
        try:
            mode = int(mode_text, 8)
            uid = int(uid_text, 10)
            gid = int(gid_text, 10)
        except ValueError:
            malformed += 1
            continue
        if not (path.startswith("/usr/bin/") or path.startswith("/usr/sbin/")):
            malformed += 1
            continue
        if not (mode & (stat.S_ISUID | stat.S_ISGID)):
            malformed += 1
            continue
        rows.append({
            "mode": mode, "owner_uid": uid, "owner_gid": gid,
            "path": path[:512],
        })
        if len(rows) >= 256:
            break
    return {"items": rows, "count": len(rows), "malformed_lines": malformed,
            "truncated": len(rows) >= 256}


def _parse_sshd_state(output):
    """Retain only four allowlisted systemd unit-state fields."""
    allowed = {"LoadState", "ActiveState", "SubState", "UnitFileState"}
    values = {}
    for line in output.splitlines()[:16]:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key not in allowed or key in values or len(value) > 64:
            return None
        if not value and key != "UnitFileState":
            return None
        if value and not all(char.isalnum() or char in "_-" for char in value):
            return None
        values[key] = value
    if set(values) != allowed:
        return None
    if values["LoadState"] not in ("loaded", "not-found", "masked", "error"):
        return None
    if values["ActiveState"] not in ("active", "reloading", "inactive", "failed",
                                      "activating", "deactivating"):
        return None
    if values["LoadState"] != "not-found" and not values["UnitFileState"]:
        return None
    return {
        "load_state": values["LoadState"],
        "active_state": values["ActiveState"],
        "sub_state": values["SubState"],
        "unit_file_state": values["UnitFileState"],
    }


SMB_PROCESS_NAMES = {
    "smbd", "nmbd", "winbindd", "ksmbd", "ksmbd.mountd",
    "samba", "samba-bgqd", "samba-dcerpcd", "samba-rpcd",
    "samba-dnsupdate", "samba-gpupdate", "samba-spoolssd",
}


def _is_smb_unit_name(unit):
    if not isinstance(unit, str) or len(unit) > 256:
        return False
    lowered = unit.lower()
    return unit.endswith((".service", ".socket")) and any(
        marker in lowered for marker in ("smb", "samba", "nmb", "winbind", "ksmbd")
    )


def _parse_smb_unit_inventory(output):
    """Retain only SMB-related systemd unit names and runtime states."""
    rows = []
    malformed = 0
    lines = output.splitlines()
    if len(lines) > 512:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            malformed += 1
            continue
        unit, load_state, active_state, sub_state = fields[:4]
        if not _is_smb_unit_name(unit):
            continue
        if (load_state not in ("loaded", "not-found", "masked", "error")
                or active_state not in ("active", "reloading", "inactive", "failed",
                                        "activating", "deactivating")
                or len(sub_state) > 64):
            malformed += 1
            continue
        rows.append({
            "unit": unit,
            "load_state": load_state,
            "active_state": active_state,
            "sub_state": sub_state,
        })
    return {"units": rows, "count": len(rows), "malformed_lines": malformed}


def _parse_smb_processes(output):
    """Retain names of known SMB server daemons only; never retain arguments or PIDs."""
    rows = []
    lines = output.splitlines()
    if len(lines) > 4096:
        return None
    for line in lines:
        name = line.strip()
        if not name:
            continue
        if len(name) > 64 or not name.isprintable():
            return None
        lowered = name.lower()
        if lowered in SMB_PROCESS_NAMES or lowered.startswith("samba-"):
            rows.append(lowered)
    unique = sorted(set(rows))
    return {"processes": unique, "process_count": len(unique)}


def _parse_smb_listeners(output):
    """Retain protocol/port only for the standard SMB and NetBIOS listener ports."""
    rows = []
    lines = output.splitlines()
    if len(lines) > 1024:
        return None
    for line in lines:
        fields = line.split()
        if not fields:
            continue
        protocol = fields[0].lower()
        if protocol not in ("tcp", "tcp6", "udp", "udp6") or len(fields) < 5:
            return None
        local_endpoint = fields[4]
        if ":" not in local_endpoint:
            return None
        port_text = local_endpoint.rsplit(":", 1)[1]
        if not port_text.isdigit():
            return None
        port = int(port_text)
        expected = (protocol.startswith("tcp") and port in (139, 445)) or (
            protocol.startswith("udp") and port in (137, 138)
        )
        if expected:
            rows.append({"protocol": "tcp" if protocol.startswith("tcp") else "udp",
                         "port": port})
    unique = sorted({(item["protocol"], item["port"]) for item in rows})
    return {"listeners": [{"protocol": proto, "port": port}
                          for proto, port in unique],
            "listener_count": len(unique)}


def _parse_ssh_unit_inventory(output):
    """Retain names/states for a bounded allowlist of SSH daemon unit names."""
    allowed = {"sshd.service", "ssh.service", "dropbear.service"}
    rows = []
    malformed = 0
    for line in output.splitlines()[:512]:
        fields = line.split()
        if len(fields) < 2:
            malformed += 1
            continue
        unit, state = fields[0], fields[1]
        if unit not in allowed:
            continue
        if state not in ("enabled", "enabled-runtime", "linked", "linked-runtime",
                         "masked", "masked-runtime", "static", "indirect",
                         "disabled", "generated", "transient", "alias"):
            malformed += 1
            continue
        rows.append({"unit": unit, "unit_file_state": state})
    return {"units": rows, "count": len(rows), "malformed_lines": malformed}


def _parse_nft_ruleset(output):
    try:
        document = json.loads(output)
    except (TypeError, ValueError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get("nftables"), list):
        return None
    tables = []
    chains = []
    for entry in document["nftables"][:2048]:
        if not isinstance(entry, dict):
            continue
        table = entry.get("table")
        if isinstance(table, dict):
            family, name = table.get("family"), table.get("name")
            if isinstance(family, str) and isinstance(name, str):
                tables.append({"family": family[:32], "name": name[:128]})
        chain = entry.get("chain")
        if isinstance(chain, dict):
            row = {}
            for key in ("family", "table", "name", "type", "hook", "policy"):
                value = chain.get(key)
                if isinstance(value, str):
                    row[key] = value[:128]
            if row:
                chains.append(row)
    return {
        "backend": "nftables",
        "ruleset_state": "empty" if not tables and not chains else "present",
        "tables": tables[:256], "chains": chains[:512],
        "table_count": len(tables), "chain_count": len(chains),
    }


def _parse_ip_json(output, kind):
    try:
        document = json.loads(output)
    except (TypeError, ValueError):
        return None
    if not isinstance(document, list) or len(document) > 512:
        return None
    rows = []
    for item in document[:512]:
        if not isinstance(item, dict):
            return None
        if kind == "links":
            name = item.get("ifname")
            flags = item.get("flags", [])
            if not isinstance(name, str) or not isinstance(flags, list):
                return None
            info = item.get("linkinfo", {})
            info_kind = info.get("info_kind") if isinstance(info, dict) else None
            rows.append({
                "name": name[:64],
                "flags": [flag[:32] for flag in flags if isinstance(flag, str)][:16],
                "mtu": item.get("mtu") if isinstance(item.get("mtu"), int) else None,
                "operstate": item.get("operstate", "")[:32] if isinstance(item.get("operstate", ""), str) else "",
                "link_type": item.get("link_type", "")[:32] if isinstance(item.get("link_type", ""), str) else "",
                "kind": info_kind[:32] if isinstance(info_kind, str) else "",
            })
        elif kind == "routes":
            row = {}
            for key in ("dst", "dev", "table", "protocol", "scope", "type", "metric"):
                value = item.get(key)
                if isinstance(value, (str, int)) and not isinstance(value, bool):
                    row[key] = value if isinstance(value, int) else value[:128]
            rows.append(row)
        elif kind == "ipv6":
            name = item.get("ifname")
            addresses = item.get("addr_info", [])
            if not isinstance(name, str) or not isinstance(addresses, list):
                return None
            metadata = []
            for address in addresses[:64]:
                if not isinstance(address, dict):
                    continue
                metadata.append({
                    "family": address.get("family", "")[:16] if isinstance(address.get("family", ""), str) else "",
                    "prefixlen": address.get("prefixlen") if isinstance(address.get("prefixlen"), int) else None,
                    "scope": address.get("scope", "")[:32] if isinstance(address.get("scope", ""), str) else "",
                })
            rows.append({"interface": name[:64], "addresses": metadata})
    return {"items": rows, "count": len(rows), "kind": kind}


def _parse_ip_brief(output):
    """Retain interface and address-family metadata, never literal IP addresses."""
    rows = []
    malformed = 0
    for line in output.splitlines()[:512]:
        fields = line.split()
        if len(fields) < 2:
            malformed += 1
            continue
        interface, state = fields[0], fields[1]
        families = []
        for token in fields[2:]:
            address = token.rsplit("/", 1)
            if len(address) != 2 or not address[1].isdigit():
                malformed += 1
                continue
            family = "ipv6" if ":" in address[0] else "ipv4"
            prefix = int(address[1])
            if prefix < 0 or prefix > (128 if family == "ipv6" else 32):
                malformed += 1
                continue
            families.append({"family": family, "prefix_length": prefix})
        rows.append({"interface": interface[:64], "state": state[:32],
                     "addresses": families[:32]})
    return {"items": rows, "count": len(rows), "malformed_lines": malformed}


def _ss_endpoint(endpoint):
    if not isinstance(endpoint, str) or ":" not in endpoint:
        return None
    host, port = endpoint.rsplit(":", 1)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not port.isdigit():
        return None
    if host in ("*", "0.0.0.0", "::"):
        bind = "wildcard"
    elif host in ("127.0.0.1", "::1", "localhost"):
        bind = "loopback"
    else:
        bind = "specific"
    family = "ipv6" if ":" in host else "ipv4"
    return {"port": int(port), "bind": bind, "family": family}


def _parse_ss(output, kind):
    """Parse bounded ss output with or without its optional Netid column.

    Single-protocol invocations (notably ``ss -H -lun``) may omit Netid.
    Mixed TCP/UDP invocations are expected to include it; without it their
    protocol cannot be inferred safely and the row is rejected.
    """
    rows = []
    malformed = 0
    protocols = ("tcp", "tcp6", "udp", "udp6")
    for line in output.splitlines()[:1024]:
        fields = line.split()
        if not fields:
            continue
        has_netid = fields[0].lower() in protocols
        if has_netid:
            proto = fields[0].lower()
            base = 1
        elif kind == "udp":
            base = 0
            proto = None
        else:
            malformed += 1
            continue
        # ss may omit State for `ss ... state established` and for
        # some protocol-filtered outputs. Detect the form by the queue
        # columns, not by assuming a fixed field offset.
        state_present = True
        if kind == "connections" and has_netid and len(fields) >= base + 4:
            state_present = not fields[base].isdigit()
        if state_present:
            if len(fields) < base + 5:
                malformed += 1
                continue
            recv_index, send_index = base + 1, base + 2
            local_index, peer_index = base + 3, base + 4
        else:
            if len(fields) < base + 4:
                malformed += 1
                continue
            recv_index, send_index = base, base + 1
            local_index, peer_index = base + 2, base + 3
        if not fields[recv_index].isdigit() or not fields[send_index].isdigit():
            malformed += 1
            continue
        endpoint = _ss_endpoint(fields[local_index])
        if endpoint is None:
            malformed += 1
            continue
        if proto is None:
            proto = "udp6" if endpoint["family"] == "ipv6" else "udp"
        row = {"protocol": proto, "local": endpoint}
        if kind == "connections":
            peer = _ss_endpoint(fields[peer_index])
            if peer is None:
                malformed += 1
                continue
            rows.append({"protocol": proto, "family": endpoint["family"]})
            continue
        if kind == "processes":
            process_field = " ".join(fields[base + 5:])
            import re
            match = re.search(r'users:\(\("([^"]{1,64})",pid=([0-9]+)', process_field)
            row["process"] = match.group(1) if match else None
        if kind == "local_services":
            known = {
                ("tcp", 22): "ssh", ("tcp", 139): "netbios-session",
                ("tcp", 445): "smb", ("udp", 53): "dns",
                ("tcp", 53): "dns", ("udp", 67): "dhcp-server",
                ("udp", 68): "dhcp-client", ("udp", 123): "ntp",
                ("udp", 137): "netbios-ns", ("udp", 138): "netbios-dgm",
                ("tcp", 631): "ipp", ("udp", 1900): "ssdp",
                ("udp", 5353): "mdns",
            }
            row["service"] = known.get((proto.replace("6", ""), endpoint["port"]))
        rows.append(row)
    missing_processes = sum(1 for row in rows if kind == "processes" and row.get("process") is None)
    return {"items": rows, "count": len(rows), "malformed_lines": malformed,
            "missing_processes": missing_processes, "kind": kind}


LOG_CONFIG_PATHS = {
    "journald.conf": "/etc/systemd/journald.conf",
    "journald.conf.d": "/etc/systemd/journald.conf.d",
    "rsyslog.conf": "/etc/rsyslog.conf",
    "rsyslog.d": "/etc/rsyslog.d",
}

TELEMETRY_CONFIG_PATHS = {
    "network-manager": "/etc/NetworkManager/NetworkManager.conf",
    "network-manager-conf.d": "/etc/NetworkManager/conf.d",
    "packagekit": "/etc/PackageKit/PackageKit.conf",
    "apt-periodic": "/etc/apt/apt.conf.d/20auto-upgrades",
    "fwupd": "/etc/fwupd/fwupd.conf",
}

LOG_RETENTION_KEYS = (
    "SystemMaxUse", "SystemKeepFree", "SystemMaxFileSize", "MaxRetentionSec",
)

REMOTE_FILESYSTEM_TYPES = (
    "nfs", "nfs4", "cifs", "smb3", "sshfs", "fuse.sshfs",
    "9p", "ceph", "glusterfs",
)
REMOVABLE_FILESYSTEM_TYPES = ("vfat", "exfat", "ntfs", "ntfs3", "udf", "iso9660")


def _metadata_record(path_label, path):
    info, error = _safe_stat(path)
    if error == "SOURCE_NOT_FOUND":
        return {"path_label": path_label, "exists": False}, None
    if error:
        return None, error
    return {
        "path_label": path_label, "exists": True,
        "mode": stat.S_IMODE(info.st_mode), "owner_uid": info.st_uid,
        "is_directory": stat.S_ISDIR(info.st_mode),
    }, None


def _parse_mount_inventory(output):
    if not output.strip():
        return {
            "removable": {"complete": False, "count": 0, "items": []},
            "remote": {"complete": False, "count": 0, "items": []},
            "malformed_lines": 1, "mounts_examined": 0,
        }
    removable = []
    remote = []
    malformed = 0
    for line in output.splitlines()[:512]:
        fields = line.split()
        if len(fields) != 2:
            malformed += 1
            continue
        target, fs_type = fields
        if not fs_type or len(fs_type) > 64:
            malformed += 1
            continue
        target_lower = target.lower()
        if fs_type in REMOTE_FILESYSTEM_TYPES:
            remote.append({
                "filesystem_type": fs_type,
                "mountpoint_label": "remote-mount-{}".format(len(remote) + 1),
            })
        elif (fs_type in REMOVABLE_FILESYSTEM_TYPES and
              (target_lower.startswith("/media/") or
               target_lower.startswith("/run/media/") or
               target_lower.startswith("/mnt/"))):
            removable.append({
                "removable": True, "filesystem_type": fs_type,
                "mountpoint_label": "removable-mount-{}".format(len(removable) + 1),
            })
    return {
        "removable": {"complete": malformed == 0, "count": len(removable),
                      "items": removable},
        "remote": {"complete": malformed == 0, "count": len(remote),
                   "items": remote},
        "malformed_lines": malformed,
        "mounts_examined": min(len(output.splitlines()), 512),
    }


def _parse_log_retention_names(raw):
    found = set()
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in LOG_RETENTION_KEYS:
            found.add(key)
    return sorted(found)


class BaseCollector:
    collector_id = "base"
    source_ids = ()

    def __init__(self, runner=None):
        self.runner = runner if runner is not None else SecureRunner()

    def _collect_source(self, source_id, context):
        if source_id not in context.allowed_sources:
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.UNAVAILABLE, {},
                            ["SOURCE_NOT_ALLOWED"])
        if source_id == "package-metadata":
            os_release, os_error = _read_fixed_file("/etc/os-release", max_bytes=4096)
            if os_error:
                return self._error_evidence(context, source_id, os_error)
            os_info = _parse_os_release(os_release)
            apt_info, apt_error = _safe_stat("/usr/bin/apt-cache")
            rpm_info, rpm_error = _safe_stat("/usr/bin/rpm")
            apt_available = (apt_info is not None and stat.S_ISREG(apt_info.st_mode)
                             and bool(apt_info.st_mode & 0o111))
            rpm_available = (rpm_info is not None and stat.S_ISREG(rpm_info.st_mode)
                             and bool(rpm_info.st_mode & 0o111))
            if os_info.get("ID") == "altlinux" and apt_available and rpm_available:
                manager = "apt"
                version_id = os_info.get("VERSION_ID", "")
                if version_id.split(".", 1)[0] != "10":
                    return Evidence(
                        _evidence_id(context.audit_id, source_id), source_id, _now(),
                        CollectorStatus.OK, {
                            "manager": manager, "metadata_state": "unsupported",
                            "security_updates_count": None,
                            "security_advisories_supported": False,
                            "reason_code": "ALT_LINUX_BRANCH_UNSUPPORTED",
                            "package_lists_refreshed": False, "packages_changed": False,
                        }, ["ALT_LINUX_BRANCH_UNSUPPORTED"],
                    )
                cache, cache_error, cache_age = load_advisory_cache("p10")
                if cache_error:
                    return Evidence(
                        _evidence_id(context.audit_id, source_id), source_id, _now(),
                        CollectorStatus.OK, {
                            "manager": manager, "metadata_state": "stale",
                            "security_updates_count": None,
                            "security_advisories_supported": False,
                            "reason_code": cache_error,
                            "branch": "p10", "cache_age_seconds": cache_age,
                            "package_lists_refreshed": False, "packages_changed": False,
                        }, [cache_error],
                    )
                result = self.runner.run("system.rpm_packages")
                if result.status != "ok" or result.truncated:
                    return self._error_evidence(
                        context, source_id,
                        result.error_code or "PACKAGE_INVENTORY_UNAVAILABLE",
                    )
                installed = _parse_rpm_inventory(
                    result.stdout.decode("utf-8", "replace")
                )
                if installed is None:
                    return self._error_evidence(
                        context, source_id, "PACKAGE_INVENTORY_PARSE_ERROR"
                    )
                pending, ambiguous = _evaluate_altlinux_security_updates(installed, cache)
                if ambiguous and not pending:
                    return Evidence(
                        _evidence_id(context.audit_id, source_id), source_id, _now(),
                        CollectorStatus.OK, {
                            "manager": manager, "metadata_state": "ambiguous",
                            "security_updates_count": None,
                            "security_advisories_supported": True,
                            "reason_code": "PACKAGE_EPOCH_UNSUPPORTED",
                            "branch": "p10", "cache_age_seconds": cache_age,
                            "installed_package_count": sum(len(versions) for versions in installed.values()),
                            "ambiguous_package_count": len(ambiguous),
                            "package_lists_refreshed": False, "packages_changed": False,
                        }, ["PACKAGE_EPOCH_UNSUPPORTED"],
                    )
                return Evidence(
                    _evidence_id(context.audit_id, source_id), source_id, _now(),
                    CollectorStatus.OK, {
                        "manager": manager, "metadata_state": "current",
                        "security_updates_count": len(pending),
                        "security_advisories_supported": True,
                        "advisory_source": "ALTRepo",
                        "branch": "p10", "cache_age_seconds": cache_age,
                        "installed_package_count": sum(len(versions) for versions in installed.values()),
                        "pending_security_packages": pending,
                        "ambiguous_package_count": len(ambiguous),
                        "comparison_complete": not bool(ambiguous),
                        "package_lists_refreshed": False,
                        "packages_changed": False,
                    }, [],
                )
            if os_info.get("ID") == "altlinux" and apt_available:
                manager = "apt"
            elif apt_available:
                manager = "apt"
            elif rpm_available:
                manager = "rpm"
            else:
                return self._error_evidence(context, source_id, "EXECUTABLE_NOT_FOUND")
            return Evidence(
                _evidence_id(context.audit_id, source_id), source_id, _now(),
                CollectorStatus.OK, {
                    "manager": manager,
                    "metadata_state": "unsupported",
                    "security_updates_count": None,
                    "ordinary_updates_count": None,
                    "security_advisories_supported": False,
                    "reason_code": "SECURITY_ADVISORY_METADATA_UNAVAILABLE",
                    "package_lists_refreshed": False,
                    "packages_changed": False,
                }, ["SECURITY_ADVISORY_METADATA_UNAVAILABLE"],
            )
        if source_id == "ssh-metadata":
            inventory_result = self.runner.run("systemd.ssh_units")
            if inventory_result.status != "ok" or inventory_result.truncated:
                inventory = {"units": [], "count": 0, "malformed_lines": 0}
                inventory_status = "SOURCE_PERMISSION_DENIED" if inventory_result.error_code in (
                    "COMMAND_PERMISSION_DENIED", "SOURCE_PERMISSION_DENIED"
                ) else (inventory_result.error_code or "COMMAND_NONZERO_EXIT")
            else:
                inventory = _parse_ssh_unit_inventory(
                    inventory_result.stdout.decode("utf-8", "replace")
                )
                inventory_status = "available"
                if inventory["malformed_lines"]:
                    inventory_status = "DATA_PARSE_ERROR"
            result = self.runner.run("systemd.sshd_state")
            if result.status != "ok" or result.truncated:
                if result.error_code in ("COMMAND_PERMISSION_DENIED", "SOURCE_PERMISSION_DENIED"):
                    return self._error_evidence(context, source_id, "SOURCE_PERMISSION_DENIED")
                return self._error_evidence(context, source_id, result.error_code or "COMMAND_NONZERO_EXIT")
            service = _parse_sshd_state(result.stdout.decode("utf-8", "replace"))
            if service is None:
                return self._error_evidence(context, source_id, "DATA_PARSE_ERROR")
            info, error = _safe_stat("/etc/ssh/sshd_config")
            config = None if error else {
                "path_label": "/etc/ssh/sshd_config",
                "mode": stat.S_IMODE(info.st_mode), "owner_uid": info.st_uid,
                "size_bytes": info.st_size, "is_directory": stat.S_ISDIR(info.st_mode),
            }
            return Evidence(
                _evidence_id(context.audit_id, source_id), source_id, _now(),
                CollectorStatus.OK, {
                    "service": service, "config": config,
                    "config_status": error or "available",
                    "ssh_unit_inventory": inventory,
                    "ssh_unit_inventory_status": inventory_status,
                    "config_contents_collected": False,
                }, [],
            )
        if source_id == "samba-metadata":
            services = {}
            for label, command_id in (
                ("smb", "systemd.smb_state"),
                ("nmb", "systemd.nmb_state"),
            ):
                result = self.runner.run(command_id)
                if result.status != "ok" or result.truncated:
                    if result.error_code in (
                        "COMMAND_PERMISSION_DENIED", "SOURCE_PERMISSION_DENIED"
                    ):
                        return self._error_evidence(
                            context, source_id, "SOURCE_PERMISSION_DENIED"
                        )
                    return self._error_evidence(
                        context, source_id,
                        result.error_code or "COMMAND_NONZERO_EXIT",
                    )
                service = _parse_sshd_state(
                    result.stdout.decode("utf-8", "replace")
                )
                if service is None:
                    return self._error_evidence(
                        context, source_id, "DATA_PARSE_ERROR"
                    )
                services[label] = service

            inventories = {}
            for label, command_id, parser in (
                ("services", "systemd.smb_services", _parse_smb_unit_inventory),
                ("sockets", "systemd.smb_sockets", _parse_smb_unit_inventory),
                ("processes", "security.smb_processes", _parse_smb_processes),
                ("listeners", "security.smb_listeners", _parse_smb_listeners),
            ):
                result = self.runner.run(command_id)
                if result.status != "ok" or result.truncated:
                    if result.error_code in (
                        "COMMAND_PERMISSION_DENIED", "SOURCE_PERMISSION_DENIED"
                    ):
                        return self._error_evidence(
                            context, source_id, "SOURCE_PERMISSION_DENIED"
                        )
                    return self._error_evidence(
                        context, source_id,
                        result.error_code or "COMMAND_NONZERO_EXIT",
                    )
                parsed = parser(result.stdout.decode("utf-8", "replace"))
                if parsed is None:
                    return self._error_evidence(
                        context, source_id, "DATA_PARSE_ERROR"
                    )
                inventories[label] = parsed

            return Evidence(
                _evidence_id(context.audit_id, source_id), source_id, _now(),
                CollectorStatus.OK,
                {
                    "services": services,
                    "unit_services": inventories["services"],
                    "unit_sockets": inventories["sockets"],
                    "processes": inventories["processes"],
                    "listeners": inventories["listeners"],
                    "configuration_inspected": False,
                    "network_probes_performed": False,
                    "process_arguments_collected": False,
                    "listener_addresses_collected": False,
                },
                [],
            )
        if source_id == "log-config":
            items, errors = [], []
            for label, path in LOG_CONFIG_PATHS.items():
                record, error = _metadata_record(label, path)
                if error:
                    errors.append(label + ":" + error)
                else:
                    items.append(record)
            status = CollectorStatus.OK if not errors else CollectorStatus.PARTIAL
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), status, {"complete": not errors, "items": items}, errors)
        if source_id == "telemetry-metadata":
            items, errors = [], []
            for label, path in TELEMETRY_CONFIG_PATHS.items():
                record, error = _metadata_record(label, path)
                if error:
                    errors.append(label + ":" + error)
                else:
                    items.append({
                        "source_id": record["path_label"],
                        "config_present": record["exists"],
                        "metadata_only": True,
                    })
            status = CollectorStatus.OK if not errors else CollectorStatus.PARTIAL
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), status, {"complete": not errors,
                            "sources_examined": len(items), "items": items}, errors)
        if source_id == "log-retention":
            raw, error = _read_fixed_file("/etc/systemd/journald.conf")
            if error:
                return self._error_evidence(context, source_id, error)
            keys = _parse_log_retention_names(raw)
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK, {
                                "source_status": "available",
                                "settings_present": keys,
                                "source_label": "journald.conf",
                                "values_collected": False,
                            }, [])
        if source_id in ("removable-mounts", "remote-mounts"):
            result = self.runner.run(COMMAND_SOURCES[source_id])
            status = _status_from_runner(result.status)
            if status != CollectorStatus.OK or result.truncated:
                if status == CollectorStatus.OK:
                    status = CollectorStatus.LIMIT_EXCEEDED
                return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                _now(), status, {},
                                [result.error_code or "OUTPUT_LIMIT_EXCEEDED"])
            output = result.stdout.decode("utf-8", "replace")
            parsed = _parse_mount_inventory(output)
            if parsed["malformed_lines"] or len(output.splitlines()) > 512:
                return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                _now(), CollectorStatus.PARTIAL, {}, ["DATA_PARSE_ERROR"])
            key = "removable" if source_id == "removable-mounts" else "remote"
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK, parsed[key], [])
        if source_id in FILE_SOURCES:
            path, parser = FILE_SOURCES[source_id]
            raw, error = _read_fixed_file(path)
            if error:
                return self._error_evidence(context, source_id, error)
            if parser is None:
                # Content is intentionally not exposed for config files that
                # may contain paths, identities, or operational directives.
                info, error = _safe_stat(path)
                if error:
                    return self._error_evidence(context, source_id, error)
                data = {"exists": True, "mode": stat.S_IMODE(info.st_mode),
                        "owner_uid": info.st_uid, "size_bytes": info.st_size}
            else:
                data = parser(raw)
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK, data, [])
        if source_id == "kernel-protections":
            values = {}
            unavailable = []
            for label, path in KERNEL_PROTECTION_FILES.items():
                raw, error = _read_fixed_file(path, max_bytes=128)
                if error:
                    unavailable.append(label + ":" + error)
                    continue
                value = raw.strip()
                if not value or len(value) > 32 or not value.lstrip("-").isdigit():
                    unavailable.append(label + ":DATA_PARSE_ERROR")
                    continue
                values[label] = int(value)
            if not values:
                status = CollectorStatus.UNAVAILABLE
            elif unavailable:
                status = CollectorStatus.PARTIAL
            else:
                status = CollectorStatus.OK
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), status, {"values": values}, unavailable)
        if source_id == "proxy-metadata":
            proxy_names = sorted(
                name[:128] for name in os.environ.keys()
                if name.lower() in ("http_proxy", "https_proxy", "ftp_proxy",
                                    "all_proxy", "no_proxy")
            )
            info, error = _safe_stat("/etc/environment")
            metadata = None if error else {
                "exists": True, "mode": stat.S_IMODE(info.st_mode),
                "owner_uid": info.st_uid, "size_bytes": info.st_size,
            }
            return Evidence(
                _evidence_id(context.audit_id, source_id), source_id, _now(),
                CollectorStatus.OK, {
                    "proxy_variable_names": proxy_names,
                    "system_environment_file": metadata,
                    "system_environment_file_status": error or "available",
                    "values_collected": False,
                }, [],
            )
        if source_id in COMMAND_SOURCES:
            result = self.runner.run(COMMAND_SOURCES[source_id])
            status = _status_from_runner(result.status)
            if status != CollectorStatus.OK or result.truncated:
                if status == CollectorStatus.OK:
                    status = CollectorStatus.LIMIT_EXCEEDED
                if result.error_code in ("COMMAND_PERMISSION_DENIED", "SOURCE_PERMISSION_DENIED"):
                    return self._error_evidence(context, source_id, "SOURCE_PERMISSION_DENIED")
                return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                _now(), status, {}, [result.error_code or "OUTPUT_LIMIT_EXCEEDED"])
            # Command output is bounded by SecureRunner and retained only in
            # memory. Do not include stderr or arbitrary error text.
            output = result.stdout.decode("utf-8", "replace")
            if source_id in ("systemd-active", "systemd-enabled"):
                data = _parse_systemd_units(
                    output, enabled=(source_id == "systemd-enabled")
                )
                if output.strip() and not data["units"]:
                    return self._error_evidence(context, source_id, "DATA_PARSE_ERROR")
                if len(output.splitlines()) > 512:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.LIMIT_EXCEEDED, {},
                                    ["OUTPUT_LIMIT_EXCEEDED"])
            elif source_id == "firewall-state":
                data = _parse_nft_ruleset(output)
                if data is None:
                    return self._error_evidence(context, source_id, "DATA_PARSE_ERROR")
            elif source_id == "firewall-service-state":
                data = _parse_sshd_state(output)
                if data is None:
                    return self._error_evidence(context, source_id, "DATA_PARSE_ERROR")
                data = {"service": data, "unit": "nftables.service"}
            elif source_id == "suid-sgid":
                data = _parse_suid_sgid(output)
                if data["malformed_lines"]:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.PARTIAL, data,
                                    ["DATA_PARSE_ERROR"])
                if data["truncated"]:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.LIMIT_EXCEEDED, data,
                                    ["OUTPUT_LIMIT_EXCEEDED"])
            elif source_id == "ip-addresses":
                data = _parse_ip_brief(output)
                if data["malformed_lines"]:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.PARTIAL, data,
                                    ["DATA_PARSE_ERROR"])
                if len(output.splitlines()) > 512:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.LIMIT_EXCEEDED, {},
                                    ["OUTPUT_LIMIT_EXCEEDED"])
            elif source_id in ("ip-links", "routes", "ipv6-config", "vpn-interfaces"):
                kind = {
                    "ip-links": "links", "routes": "routes",
                    "ipv6-config": "ipv6", "vpn-interfaces": "links",
                }[source_id]
                data = _parse_ip_json(output, kind)
                if data is None:
                    return self._error_evidence(context, source_id, "DATA_PARSE_ERROR")
                if source_id == "vpn-interfaces":
                    prefixes = ("tun", "tap", "wg", "ppp", "tailscale", "zt", "vpn")
                    matches = [
                        item for item in data["items"]
                        if item["name"].lower().startswith(prefixes)
                        or item.get("kind", "").lower() in ("wireguard", "tun", "tap")
                    ]
                    data = {"candidates": matches, "candidate_count": len(matches),
                            "interfaces_examined": data["count"],
                            "heuristic_only": True}
            elif source_id in ("udp-listeners", "connections", "listener-processes", "local-services"):
                kind = {
                    "udp-listeners": "udp", "connections": "connections",
                    "listener-processes": "processes", "local-services": "local_services",
                }[source_id]
                data = _parse_ss(output, kind)
                if data["malformed_lines"]:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.PARTIAL, data,
                                    ["DATA_PARSE_ERROR"])
                if len(output.splitlines()) > 1024:
                    return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                                    _now(), CollectorStatus.LIMIT_EXCEEDED, {},
                                    ["OUTPUT_LIMIT_EXCEEDED"])
            else:
                lines = [line[:512] for line in output.splitlines()[:128]]
                data = {"lines": lines}
            warnings = (["PROCESS_METADATA_UNAVAILABLE"]
                        if source_id == "listener-processes" and data.get("missing_processes") else [])
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK, data, warnings)
        if source_id == "environment-names":
            names = sorted(name[:128] for name in os.environ.keys())[:256]
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK, {"names": names}, [])
        if source_id in ("home-inventory", "home-permissions"):
            home = os.path.expanduser("~")
            info, error = _safe_stat(home)
            if error:
                return self._error_evidence(context, source_id, error)
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), CollectorStatus.OK,
                            {"home_exists": True, "mode": stat.S_IMODE(info.st_mode),
                             "owner_uid": info.st_uid}, [])
        if source_id == "temp-permissions":
            result = {}
            warnings = []
            for path in ("/tmp", "/var/tmp"):
                info, error = _safe_stat(path)
                if error:
                    warnings.append(path + ":" + error)
                else:
                    result[path] = {"mode": stat.S_IMODE(info.st_mode),
                                    "owner_uid": info.st_uid,
                                    "is_directory": stat.S_ISDIR(info.st_mode)}
            status = CollectorStatus.OK if result else CollectorStatus.UNAVAILABLE
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), status, result, warnings)
        if source_id in METADATA_SOURCES:
            paths = METADATA_SOURCES[source_id]
            home = os.path.expanduser("~")
            items = []
            warnings = []
            for item in paths:
                path = item if item.startswith("/") else os.path.join(home, item)
                info, error = _safe_stat(path)
                if error:
                    warnings.append(error)
                else:
                    items.append({"path_label": item, "mode": stat.S_IMODE(info.st_mode),
                                  "owner_uid": info.st_uid, "size_bytes": info.st_size,
                                  "is_directory": stat.S_ISDIR(info.st_mode)})
            status = CollectorStatus.OK if items else CollectorStatus.UNAVAILABLE
            return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                            _now(), status, {"items": items}, warnings)
        return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                        _now(), CollectorStatus.UNAVAILABLE, {},
                        ["SOURCE_UNSUPPORTED"])

    @staticmethod
    def _error_evidence(context, source_id, error):
        mapping = {
            "SOURCE_NOT_FOUND": CollectorStatus.UNAVAILABLE,
            "EXECUTABLE_NOT_FOUND": CollectorStatus.UNAVAILABLE,
            "COMMAND_NONZERO_EXIT": CollectorStatus.ERROR,
            "SOURCE_PERMISSION_DENIED": CollectorStatus.UNAVAILABLE,
            "OUTPUT_LIMIT_EXCEEDED": CollectorStatus.LIMIT_EXCEEDED,
            "SYMLINK_REJECTED": CollectorStatus.UNAVAILABLE,
        }
        return Evidence(_evidence_id(context.audit_id, source_id), source_id,
                        _now(), mapping.get(error, CollectorStatus.ERROR), {}, [error])

    def collect(self, context):
        if not isinstance(context, CollectorContext):
            raise TypeError("context must be a CollectorContext")
        started = time.monotonic()
        evidence = {}
        warnings = []
        errors = []
        candidates = self.source_ids
        if context.requested_sources is not None:
            requested = set(context.requested_sources)
            candidates = tuple(source for source in candidates if source in requested)
        selected = candidates[:MAX_EVIDENCE_ITEMS]
        truncated = len(candidates) > len(selected)
        for source_id in selected:
            try:
                item = self._collect_source(source_id, context)
            except Exception:
                item = self._error_evidence(context, source_id, "COLLECTOR_INTERNAL_ERROR")
            evidence[source_id] = item
            if item.status != CollectorStatus.OK:
                errors.extend(item.warnings or ["SOURCE_UNAVAILABLE"])
        if truncated:
            warnings.append("Evidence item limit reached.")
        if not evidence or all(item.status == CollectorStatus.UNAVAILABLE for item in evidence.values()):
            status = CollectorStatus.UNAVAILABLE
        elif any(item.status != CollectorStatus.OK for item in evidence.values()):
            status = CollectorStatus.PARTIAL
        else:
            status = CollectorStatus.OK
        return CollectorResult(
            collector_id=self.collector_id, status=status, collected_at=_now(),
            evidence=evidence, error_codes=sorted(set(errors)),
            warnings=warnings, duration_ms=int((time.monotonic() - started) * 1000),
            truncated=truncated,
        )


class SystemCollector(BaseCollector):
    collector_id = "system"
    source_ids = ("os-release", "system-uname", "package-metadata",
                  "systemd-active", "systemd-enabled", "fstab-metadata",
                  "mounts", "kernel-protections")


class SecurityCollector(BaseCollector):
    collector_id = "security"
    source_ids = ("firewall-state", "firewall-service-state", "passwd-metadata",
                  "sudo-metadata", "critical-permissions", "ssh-metadata",
                  "samba-metadata", "suid-sgid")


class NetworkCollector(BaseCollector):
    collector_id = "network"
    source_ids = ("ip-links", "ip-addresses", "routes", "dns-config",
                  "tcp-listeners", "udp-listeners", "connections",
                  "listener-processes", "ipv6-config", "proxy-metadata",
                  "vpn-interfaces", "local-services")


class PrivacyCollector(BaseCollector):
    collector_id = "privacy"
    source_ids = ("home-inventory", "home-permissions", "environment-names",
                  "sensitive-file-metadata", "history-metadata", "log-config",
                  "telemetry-metadata", "autostart-metadata", "temp-permissions",
                  "removable-mounts", "remote-mounts", "log-retention")


DEFAULT_COLLECTORS = (
    SystemCollector, SecurityCollector, NetworkCollector, PrivacyCollector,
)
