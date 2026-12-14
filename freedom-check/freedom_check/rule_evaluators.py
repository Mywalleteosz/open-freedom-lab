"""Pure, conservative predicates for the fixed Freedom Check rule catalog.

Evaluators inspect only sanitized Evidence supplied by the orchestrator. They
never read files, execute commands, access the environment, or use the network.
"""
from .contracts import Confidence, FindingStatus


def _result(status, summary, confidence=Confidence.MEDIUM, reason=None):
    from .rule_engine import Evaluation
    return Evaluation(status, summary, confidence, reason)


def _data(items):
    return items[0].data if items else {}


def _unknown(reason):
    return _result(
        FindingStatus.UNKNOWN,
        "The available metadata is insufficient for a reliable conclusion.",
        Confidence.LOW, reason,
    )


def _inventory(rule, items, context):
    data = _data(items)
    lines = data.get("lines")
    if not isinstance(lines, list):
        return _unknown("Expected bounded command output was not present.")
    if not lines or not all(isinstance(line, str) for line in lines):
        return _unknown("Command output was empty or malformed.")
    return _result(
        FindingStatus.PASS,
        "The local inventory source returned bounded records; this is not a security verdict on each record.",
        Confidence.MEDIUM,
        "Inventory only; individual entries require separate policy checks.",
    )


def _fw001(rule, items, context):
    data = _data(items)
    required = ("NAME", "ID", "VERSION_ID")
    if not all(isinstance(data.get(key), str) and data[key].strip() for key in required):
        return _unknown("OS release metadata is missing required allowlisted fields.")
    return _result(FindingStatus.PASS, "Operating-system identity metadata is present.", Confidence.HIGH)


def _fw006(rule, items, context):
    data = _data(items)
    total = data.get("account_count")
    uid_zero = data.get("uid_zero_count")
    if not isinstance(total, int) or isinstance(total, bool) or total < 1:
        return _unknown("Account count is missing or invalid.")
    if not isinstance(uid_zero, int) or isinstance(uid_zero, bool) or uid_zero < 0:
        return _unknown("UID 0 account count is missing or invalid.")
    if uid_zero > 1:
        return _result(FindingStatus.FAIL, "Multiple UID 0 accounts are present in passwd metadata.", Confidence.HIGH)
    if uid_zero == 0:
        return _unknown("No UID 0 account was found; passwd evidence may be incomplete or nonstandard.")
    return _result(FindingStatus.PASS, "Exactly one UID 0 account is present in passwd metadata.", Confidence.HIGH)


def _metadata_items(items):
    data = _data(items)
    values = data.get("items")
    if not isinstance(values, list):
        return None
    valid = []
    for item in values:
        if not isinstance(item, dict):
            return None
        if not isinstance(item.get("path_label"), str):
            return None
        if not isinstance(item.get("mode"), int) or isinstance(item.get("mode"), bool):
            return None
        if not isinstance(item.get("owner_uid"), int) or isinstance(item.get("owner_uid"), bool):
            return None
        valid.append(item)
    return valid


def _fw007(rule, items, context):
    found = _metadata_items(items)
    if found is None or len(found) != 1 or found[0]["path_label"] != "/etc/sudoers":
        return _unknown("Sudoers metadata is missing, malformed, or references an unexpected path.")
    item = found[0]
    if item["owner_uid"] != 0:
        return _result(FindingStatus.FAIL, "The sudoers file is not owned by UID 0.", Confidence.HIGH)
    if item["mode"] & 0o022:
        return _result(FindingStatus.FAIL, "The sudoers file is writable by group or others.", Confidence.HIGH)
    if item["mode"] & 0o004:
        return _result(FindingStatus.FAIL, "The sudoers file is readable by others.", Confidence.HIGH)
    return _result(
        FindingStatus.PASS,
        "Sudoers ownership and basic permission metadata meet the local baseline.",
        Confidence.HIGH,
        "The sudoers file contents and included configuration were not inspected.",
    )


def _fw008(rule, items, context):
    found = _metadata_items(items)
    expected = {"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}
    if found is None:
        return _unknown("Critical-file metadata is malformed.")
    by_path = {item["path_label"]: item for item in found}
    if not expected.issubset(set(by_path)):
        return _unknown("One or more critical account files could not be inspected.")
    ambiguous_group_read = []
    for path in sorted(expected):
        item = by_path[path]
        if item["owner_uid"] != 0:
            return _result(FindingStatus.FAIL, path + " is not owned by UID 0.", Confidence.HIGH)
        mode = item["mode"]
        if mode & 0o022:
            return _result(FindingStatus.FAIL, path + " is writable by group or others.", Confidence.HIGH)
        if path in ("/etc/shadow", "/etc/gshadow") and mode & 0o004:
            return _result(FindingStatus.FAIL, path + " is world-readable.", Confidence.HIGH)
        if path in ("/etc/shadow", "/etc/gshadow") and mode & 0o040:
            ambiguous_group_read.append(path)
    if ambiguous_group_read:
        return _unknown(
            "Group-readable shadow metadata found for " + ", ".join(ambiguous_group_read)
            + "; group ownership was not collected, so access cannot be classified safely."
        )
    return _result(
        FindingStatus.PASS,
        "The four critical account files are root-owned and have no group/other write permission; shadow files are not world-readable.",
        Confidence.HIGH,
    )


def _fw009(rule, items, context):
    data = _data(items)
    service = data.get("service")
    config = data.get("config")
    config_status = data.get("config_status")
    if not isinstance(service, dict):
        return _unknown("SSH daemon service state is missing or malformed.")
    load_state = service.get("load_state")
    if load_state not in ("loaded", "not-found", "masked", "error"):
        return _unknown("SSH daemon load state is missing or malformed.")
    inventory = data.get("ssh_unit_inventory")
    inventory_status = data.get("ssh_unit_inventory_status")
    if inventory_status == "available" and isinstance(inventory, dict):
        units = inventory.get("units")
        if not isinstance(units, list):
            return _unknown("SSH service inventory is malformed.")
        alternative_units = [item for item in units
                             if isinstance(item, dict)
                             and item.get("unit") in ("ssh.service", "dropbear.service")]
        if load_state == "not-found" and not alternative_units and config_status == "SOURCE_NOT_FOUND" and config is None:
            return _result(
                FindingStatus.NOT_APPLICABLE,
                "No supported SSH daemon unit or main OpenSSH daemon configuration file was found.",
                Confidence.MEDIUM,
                "The inventory is limited to sshd.service, ssh.service, and dropbear.service; custom unit names and standalone daemons are not ruled out.",
            )
        if alternative_units:
            return _unknown("An alternative SSH daemon unit is installed; its runtime state and configuration are not evaluated by FW-009.")
    elif load_state == "not-found" and inventory_status != "available":
        return _unknown("The primary SSH unit is absent, but alternative SSH unit inventory is unavailable.")
    if load_state != "loaded":
        return _unknown("SSH daemon service is not loaded; configuration applicability cannot be established.")
    if config_status != "available" or not isinstance(config, dict):
        return _unknown("The loaded SSH daemon has no readable metadata for its main configuration file.")
    if (config.get("path_label") != "/etc/ssh/sshd_config"
            or config.get("is_directory") is not False
            or not isinstance(config.get("owner_uid"), int)
            or isinstance(config.get("owner_uid"), bool)
            or not isinstance(config.get("mode"), int)
            or isinstance(config.get("mode"), bool)
            or config.get("mode") < 0 or config.get("mode") > 0o7777):
        return _unknown("SSH daemon configuration metadata is malformed or references an unexpected path.")
    item = config
    if item["owner_uid"] != 0 or item["mode"] & 0o022:
        return _result(FindingStatus.FAIL, "SSH daemon configuration is not root-owned or is writable by group/others.", Confidence.HIGH)
    return _result(
        FindingStatus.PASS,
        "SSH daemon configuration file ownership and write permissions meet the metadata baseline.",
        Confidence.MEDIUM,
        "SSH directives, included files, host keys, and effective daemon settings were not inspected.",
    )


def _fw002(rule, items, context):
    data = _data(items)
    manager = data.get("manager")
    state = data.get("metadata_state")
    count = data.get("security_updates_count")
    if manager not in ("apt", "rpm"):
        return _unknown("Package manager metadata is missing or unsupported.")
    if state != "current":
        reason_code = data.get("reason_code")
        if reason_code == "SECURITY_ADVISORY_METADATA_UNAVAILABLE":
            return _unknown("The detected package manager does not expose a verified security-advisory classification source; ordinary upgrades cannot be treated as security updates.")
        if isinstance(reason_code, str) and reason_code.startswith("SECURITY_ADVISORY_CACHE_"):
            return _unknown("A fresh, validated ALTRepo security-advisory cache is unavailable; run the explicit advisory refresh command.")
        if reason_code == "PACKAGE_EPOCH_UNSUPPORTED":
            return _unknown("One or more installed package epochs cannot be compared safely with ALTRepo package versions.")
        if reason_code == "ALT_LINUX_BRANCH_UNSUPPORTED":
            return _unknown("No verified ALTRepo advisory mapping is configured for this ALT Linux branch.")
        return _unknown("Security update metadata is stale or its freshness cannot be established.")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return _unknown("Security update count is missing or invalid.")
    if data.get("advisory_source") == "ALTRepo":
        branch = data.get("branch")
        age = data.get("cache_age_seconds")
        installed_count = data.get("installed_package_count")
        packages = data.get("pending_security_packages")
        ambiguous_count = data.get("ambiguous_package_count", 0)
        if (branch != "p10" or not isinstance(age, int) or isinstance(age, bool)
                or age < 0 or age > 7 * 24 * 60 * 60
                or not isinstance(installed_count, int) or isinstance(installed_count, bool)
                or installed_count < 1 or data.get("security_advisories_supported") is not True
                or not isinstance(packages, list)
                or len(packages) != count
                or not isinstance(ambiguous_count, int) or isinstance(ambiguous_count, bool)
                or ambiguous_count < 0
                or data.get("comparison_complete") is not (ambiguous_count == 0)):
            return _unknown("ALTRepo cache metadata or installed RPM inventory is incomplete.")
        seen_names = set()
        for package in packages:
            if (not isinstance(package, dict)
                    or not isinstance(package.get("name"), str)
                    or not package["name"]
                    or any(char.isspace() for char in package["name"])
                    or package["name"] in seen_names
                    or not isinstance(package.get("errata_id"), str)
                    or not package["errata_id"].startswith("ALT-PU-")
                    or not isinstance(package.get("installed_version"), str)
                    or not isinstance(package.get("fixed_version"), str)
                    or not isinstance(package.get("vulnerability_count"), int)
                    or isinstance(package.get("vulnerability_count"), bool)
                    or package["vulnerability_count"] < 1):
                return _unknown("ALTRepo pending package evidence is malformed.")
            seen_names.add(package["name"])
        if count:
            names = ", ".join(item["name"] for item in packages[:10])
            suffix = " (and more)" if count > 10 else ""
            return _result(
                FindingStatus.FAIL,
                "Installed packages are below ALTRepo security-fixed versions.",
                Confidence.HIGH,
                "{} package(s) have pending security fixes: {}{}. Package contents were not changed{}.".format(
                    count, names, suffix,
                    ", and {} additional package(s) could not be compared because of non-zero epochs".format(
                        ambiguous_count
                    ) if ambiguous_count else ""
                ),
            )
        if ambiguous_count:
            return _unknown("No comparable package was found below its security-fixed version, but {} package(s) use non-zero RPM epochs that the ALTRepo API does not expose.".format(ambiguous_count))
        return _result(
            FindingStatus.PASS,
            "The current ALTRepo p10 advisory cache reports no installed package below its known security-fixed version.",
            Confidence.MEDIUM,
            "Comparison covers public ALT-PU records with vulnerability references, the installed RPM inventory, and a cache no older than seven days. It does not prove that ALTRepo contains every upstream advisory.",
        )
    if count:
        return _result(
            FindingStatus.FAIL,
            "Security update metadata reports pending security updates.",
            Confidence.HIGH,
            "The package manager reported {} pending security update(s); package contents were not changed.".format(count),
        )
    return _result(
        FindingStatus.PASS,
        "Current package metadata reports no pending security updates.",
        Confidence.MEDIUM,
        "This result depends on the package manager's local metadata and does not prove that every repository advisory is known.",
    )


def _systemd_inventory(items, enabled=False):
    data = _data(items)
    units = data.get("units")
    count = data.get("count")
    if not isinstance(units, list) or not isinstance(count, int) or isinstance(count, bool):
        return _unknown("Systemd unit inventory is missing or malformed.")
    if count != len(units) or count < 1:
        return _unknown("Systemd unit inventory is empty or internally inconsistent.")
    for item in units:
        if not isinstance(item, dict) or not isinstance(item.get("unit"), str):
            return _unknown("Systemd unit inventory contains a malformed record.")
        if enabled:
            if item.get("state") != "enabled" or not isinstance(item.get("preset"), str):
                return _unknown("Enabled unit inventory contains an unexpected state.")
        else:
            if item.get("active") != "active" or item.get("sub") != "running":
                return _unknown("Active unit inventory contains a non-running record.")
    return _result(
        FindingStatus.PASS,
        "The bounded systemd {} service inventory was collected.".format(
            "enabled" if enabled else "active"
        ),
        Confidence.MEDIUM,
        "Inventory only: service necessity, unit contents, privileges, and exposure were not assessed.",
    )


def _fw003(rule, items, context):
    return _systemd_inventory(items, enabled=False)


def _fw004(rule, items, context):
    return _systemd_inventory(items, enabled=True)


def _fw005(rule, items, context):
    evidence = {item.source_id: item.data for item in items}
    data = evidence.get("firewall-state")
    service_data = evidence.get("firewall-service-state")

    if not isinstance(data, dict):
        return _unknown("Firewall ruleset metadata is missing or malformed.")
    if not isinstance(service_data, dict) or service_data.get("unit") != "nftables.service":
        return _unknown("nftables.service state metadata is missing or references an unexpected unit.")

    service = service_data.get("service")
    if not isinstance(service, dict):
        return _unknown("nftables.service state is missing or malformed.")
    load_state = service.get("load_state")
    active_state = service.get("active_state")
    sub_state = service.get("sub_state")
    unit_file_state = service.get("unit_file_state")
    if (load_state not in ("loaded", "not-found", "masked", "error")
            or active_state not in ("active", "reloading", "inactive", "failed",
                                    "activating", "deactivating")
            or not isinstance(sub_state, str) or len(sub_state) > 64
            or not isinstance(unit_file_state, str) or len(unit_file_state) > 64):
        return _unknown("nftables.service state fields are incomplete or malformed.")
    if load_state == "error":
        return _unknown("systemd could not establish a reliable load state for nftables.service.")
    if load_state == "not-found" and active_state != "inactive":
        return _unknown("nftables.service reports an inconsistent not-found/active state.")
    if load_state != "not-found" and not unit_file_state:
        return _unknown("nftables.service unit-file state is missing.")
    if active_state not in ("active", "inactive"):
        return _unknown("nftables.service is transitioning or failed; a stable service state was not established.")

    service_note = "nftables.service is {} (load state: {}).".format(
        active_state, load_state
    )
    if data.get("backend") != "nftables":
        return _unknown("No supported nftables firewall backend metadata was collected.")
    if data.get("ruleset_state") == "empty":
        return _unknown(
            "The nftables ruleset was read successfully but contains no tables or chains; "
            + service_note + " Other firewall backends were not assessed."
        )
    chains = data.get("chains")
    if not isinstance(chains, list) or not all(isinstance(chain, dict) for chain in chains):
        return _unknown("Firewall chain metadata is missing or malformed.")
    input_chains = [
        chain for chain in chains
        if chain.get("hook") == "input" and chain.get("type") == "filter"
    ]
    if not input_chains:
        return _unknown(
            "No nftables input filter base chain was identified; "
            + service_note + " Another firewall backend may be active."
        )
    policies = [chain.get("policy") for chain in input_chains]
    if not all(isinstance(policy, str) for policy in policies):
        return _unknown("One or more nftables input chains have no interpretable base policy.")
    if all(policy in ("drop", "reject") for policy in policies):
        return _result(
            FindingStatus.PASS,
            "All identified nftables input filter base chains have a default drop/reject policy.",
            Confidence.MEDIUM,
            service_note + " Rule expressions, persistence across reboot, and other firewall backends were not inspected; this is not a complete firewall audit.",
        )
    return _unknown(
        "The nftables input filter base chain does not establish a default-deny policy; "
        + service_note + " Individual rules and other backends were not inspected."
    )


def _fw010(rule, items, context):
    data = _data(items)
    found = data.get("items")
    count = data.get("count")
    if not isinstance(found, list) or not isinstance(count, int) or isinstance(count, bool):
        return _unknown("SUID/SGID inventory is missing or malformed.")
    if count != len(found) or data.get("truncated") is not False:
        return _unknown("SUID/SGID inventory is incomplete or internally inconsistent.")
    for item in found:
        if not isinstance(item, dict):
            return _unknown("SUID/SGID inventory contains a malformed record.")
        mode, owner_uid, path = item.get("mode"), item.get("owner_uid"), item.get("path")
        if (not isinstance(mode, int) or isinstance(mode, bool)
                or not isinstance(owner_uid, int) or isinstance(owner_uid, bool)
                or not isinstance(path, str)
                or not (path.startswith("/usr/bin/") or path.startswith("/usr/sbin/"))
                or not mode & 0o6000):
            return _unknown("SUID/SGID inventory contains an invalid or unexpected record.")
        if mode & 0o022:
            return _result(
                FindingStatus.FAIL,
                "A SUID/SGID executable is writable by group or others.",
                Confidence.HIGH,
                "Writable privileged executable metadata: " + path,
            )
        if mode & 0o4000 and owner_uid != 0:
            return _result(
                FindingStatus.FAIL,
                "A SUID executable is not owned by UID 0.",
                Confidence.HIGH,
                "Unexpected owner for SUID executable: " + path,
            )
    return _result(
        FindingStatus.PASS,
        "The bounded SUID/SGID inventory contains no detected group/other-writable privileged executable or non-root-owned SUID executable.",
        Confidence.MEDIUM,
        "Only regular files under /usr/bin and /usr/sbin were inventoried; other filesystem locations were not scanned.",
    )


def _fw012(rule, items, context):
    values = _data(items).get("values")
    thresholds = {
        "randomize_va_space": (2, "ASLR"),
        "kptr_restrict": (1, "kernel pointer restriction"),
        "dmesg_restrict": (1, "dmesg restriction"),
        "ptrace_scope": (1, "ptrace restriction"),
        "protected_hardlinks": (1, "protected hardlinks"),
        "protected_symlinks": (1, "protected symlinks"),
        "unprivileged_bpf_disabled": (1, "unprivileged BPF restriction"),
    }
    if not isinstance(values, dict) or set(values) != set(thresholds):
        return _unknown("One or more required kernel protection values are missing.")
    weak = []
    for key, (minimum, label) in thresholds.items():
        value = values.get(key)
        if not isinstance(value, int) or isinstance(value, bool):
            return _unknown("Kernel protection value is malformed: " + key)
        if value < minimum:
            weak.append(label)
    if weak:
        return _result(
            FindingStatus.FAIL,
            "One or more kernel hardening values are below the desktop baseline: " + ", ".join(weak) + ".",
            Confidence.MEDIUM,
            "This is a baseline assessment; kernel support and distribution-specific policy may require review.",
        )
    return _result(
        FindingStatus.PASS,
        "All seven collected kernel protection values meet the configured desktop baseline.",
        Confidence.MEDIUM,
        "The assessment covers only the seven allowlisted sysctl values, not all kernel hardening features.",
    )


def _fw011(rule, items, context):
    return _inventory(rule, items, context)


def _nw002(rule, items, context):
    data = _data(items)
    rows = data.get("items")
    count = data.get("count")
    if (not isinstance(rows, list) or not isinstance(count, int)
            or isinstance(count, bool) or count != len(rows) or not rows):
        return _unknown("IP interface metadata is missing, empty, or inconsistent.")
    if not all(isinstance(row, dict) and isinstance(row.get("interface"), str)
               and isinstance(row.get("addresses"), list) for row in rows):
        return _unknown("IP interface metadata is malformed.")
    return _result(
        FindingStatus.PASS,
        "Interface address-family metadata was collected without retaining literal IP addresses.",
        Confidence.MEDIUM,
        "This validates inventory availability only; address reachability and network exposure were not assessed.",
    )


def _nw004(rule, items, context):
    entries = _data(items).get("entries")
    if not isinstance(entries, list):
        return _unknown("DNS configuration entries are missing or malformed.")
    nameservers = [
        item for item in entries
        if isinstance(item, dict) and item.get("directive") == "nameserver"
        and isinstance(item.get("value"), str) and item["value"].strip()
    ]
    if not nameservers:
        return _result(FindingStatus.FAIL, "No nameserver directive was found in the collected resolver configuration.", Confidence.MEDIUM)
    return _result(FindingStatus.PASS, "At least one resolver nameserver is configured.", Confidence.HIGH)


def _nw005(rule, items, context):
    lines = _data(items).get("lines")
    if not isinstance(lines, list) or not lines or not all(isinstance(line, str) for line in lines):
        return _unknown("TCP listener output is missing or malformed.")
    header_seen = any(line.split()[:1] == ["State"] for line in lines)
    listener_seen = any(line.split()[:1] == ["LISTEN"] for line in lines)
    if not header_seen and not listener_seen:
        return _unknown("TCP listener output does not match the expected ss -lnt format.")
    return _result(
        FindingStatus.PASS,
        "The local TCP listener inventory was collected; listed sockets are not individually classified as vulnerabilities.",
        Confidence.MEDIUM,
        "This is an inventory result, not a policy assessment of exposure or owning processes.",
    )


def _nw001(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "links" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows) or count < 1):
        return _unknown("Network interface inventory is missing, empty, or inconsistent.")
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("name"), str)
                or not row["name"] or not isinstance(row.get("flags"), list)
                or not all(isinstance(flag, str) for flag in row["flags"])):
            return _unknown("Network interface inventory contains a malformed record.")
        mtu = row.get("mtu")
        if mtu is not None and (not isinstance(mtu, int) or isinstance(mtu, bool) or mtu < 0):
            return _unknown("Network interface MTU metadata is invalid.")
    return _result(
        FindingStatus.PASS,
        "Network interface metadata was collected.",
        Confidence.MEDIUM,
        "Interface names, flags, MTU, and link metadata are inventory only; link trust, exposure, and configuration correctness were not assessed.",
    )


def _nw003(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "routes" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows) or count < 1):
        return _unknown("Routing table inventory is missing, empty, or inconsistent.")
    allowed = {"dst", "dev", "table", "protocol", "scope", "type", "metric"}
    for row in rows:
        if not isinstance(row, dict) or not row or not set(row).issubset(allowed):
            return _unknown("Routing table contains a malformed or unexpected record.")
        if any(not isinstance(value, (str, int)) or isinstance(value, bool)
               for value in row.values()):
            return _unknown("Routing table fields have invalid types.")
    return _result(
        FindingStatus.PASS,
        "Routing table metadata was collected.",
        Confidence.MEDIUM,
        "Gateway addresses and preferred source addresses are intentionally discarded; route correctness and reachability were not tested.",
    )


def _nw006(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "udp" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows)):
        return _unknown("UDP listener inventory is missing or inconsistent.")
    for row in rows:
        endpoint = row.get("local") if isinstance(row, dict) else None
        if (not isinstance(endpoint, dict)
                or not isinstance(endpoint.get("port"), int)
                or isinstance(endpoint.get("port"), bool)
                or not 0 <= endpoint["port"] <= 65535
                or endpoint.get("bind") not in ("wildcard", "loopback", "specific")
                or endpoint.get("family") not in ("ipv4", "ipv6")
                or row.get("protocol") not in ("udp", "udp6")):
            return _unknown("UDP listener inventory contains a malformed endpoint.")
    return _result(
        FindingStatus.PASS,
        "UDP listener inventory was collected; {} listener(s) were reported.".format(count),
        Confidence.MEDIUM,
        "Listener presence is not itself a vulnerability; service necessity, firewall reachability, and process ownership were not assessed.",
    )


def _nw007(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "connections" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows)):
        return _unknown("Established connection inventory is missing or inconsistent.")
    for row in rows:
        if (not isinstance(row, dict) or row.get("protocol") not in ("tcp", "tcp6", "udp", "udp6")
                or row.get("family") not in ("ipv4", "ipv6")):
            return _unknown("Established connection inventory contains a malformed record.")
    return _result(
        FindingStatus.PASS,
        "Established connection metadata was collected; {} connection(s) were reported.".format(count),
        Confidence.MEDIUM,
        "Remote/local endpoints and process identifiers are discarded; connection legitimacy and peer identity were not assessed.",
    )


def _nw008(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "processes" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows)):
        return _unknown("Listening process inventory is missing or inconsistent.")
    for row in rows:
        endpoint = row.get("local") if isinstance(row, dict) else None
        if (not isinstance(endpoint, dict)
                or not isinstance(row.get("process"), str) or not row["process"]
                or not isinstance(endpoint.get("port"), int)
                or isinstance(endpoint.get("port"), bool)
                or not 0 <= endpoint["port"] <= 65535
                or endpoint.get("bind") not in ("wildcard", "loopback", "specific")
                or endpoint.get("family") not in ("ipv4", "ipv6")
                or row.get("protocol") not in ("tcp", "tcp6", "udp", "udp6")):
            return _unknown("Listening process inventory contains missing or malformed process metadata.")
    return _result(
        FindingStatus.PASS,
        "Listening socket and process-name metadata was collected; {} record(s) were reported.".format(count),
        Confidence.MEDIUM,
        "Process IDs are discarded; process identity, executable integrity, privileges, and socket exposure were not assessed.",
    )


def _nw009(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "ipv6" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows) or count < 1):
        return _unknown("IPv6 interface inventory is missing, empty, or inconsistent.")
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("interface"), str)
                or not isinstance(row.get("addresses"), list)):
            return _unknown("IPv6 interface inventory contains a malformed record.")
        for address in row["addresses"]:
            if (not isinstance(address, dict)
                    or not isinstance(address.get("family"), str)
                    or (address.get("prefixlen") is not None
                        and (not isinstance(address["prefixlen"], int)
                             or isinstance(address["prefixlen"], bool)
                             or not 0 <= address["prefixlen"] <= 128))):
                return _unknown("IPv6 address metadata contains an invalid record.")
    return _result(
        FindingStatus.PASS,
        "IPv6 interface metadata was collected.",
        Confidence.MEDIUM,
        "Literal IPv6 addresses are discarded; this does not establish global IPv6 disablement, reachability, or firewall protection.",
    )


def _nw010(rule, items, context):
    data = _data(items)
    names = data.get("proxy_variable_names")
    if (not isinstance(names, list)
            or not all(isinstance(name, str) and name.lower() in
                       ("http_proxy", "https_proxy", "ftp_proxy", "all_proxy", "no_proxy")
                       for name in names)
            or data.get("values_collected") is not False):
        return _unknown("Proxy metadata is missing, malformed, or includes an unexpected data-collection mode.")
    status = data.get("system_environment_file_status")
    if not isinstance(status, str) or not status:
        return _unknown("System environment file metadata status is missing.")
    return _result(
        FindingStatus.PASS,
        "Process-environment proxy variable names were inspected without collecting their values.",
        Confidence.LOW,
        "An empty name list does not prove that no proxy is configured; shell, desktop, application, and system-wide proxy settings may differ. System environment file status: " + status + ".",
    )


def _nw011(rule, items, context):
    data = _data(items)
    candidates = data.get("candidates")
    candidate_count = data.get("candidate_count")
    examined = data.get("interfaces_examined")
    if (data.get("heuristic_only") is not True or not isinstance(candidates, list)
            or not isinstance(candidate_count, int) or isinstance(candidate_count, bool)
            or candidate_count != len(candidates)
            or not isinstance(examined, int) or isinstance(examined, bool)
            or examined < candidate_count):
        return _unknown("VPN interface heuristic metadata is missing or inconsistent.")
    if not all(isinstance(row, dict) and isinstance(row.get("name"), str)
               for row in candidates):
        return _unknown("VPN candidate inventory contains a malformed record.")
    return _result(
        FindingStatus.PASS,
        "VPN interface heuristic completed; {} candidate interface(s) were identified.".format(candidate_count),
        Confidence.LOW,
        "Name/type matching is heuristic only: no candidate does not prove that a VPN is absent, and tunnels implemented outside visible interfaces may be missed.",
    )


def _nw012(rule, items, context):
    data = _data(items)
    rows, count = data.get("items"), data.get("count")
    if (data.get("kind") != "local_services" or not isinstance(rows, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(rows)):
        return _unknown("Local service inventory is missing or inconsistent.")
    for row in rows:
        endpoint = row.get("local") if isinstance(row, dict) else None
        if (not isinstance(endpoint, dict)
                or not isinstance(endpoint.get("port"), int)
                or isinstance(endpoint.get("port"), bool)
                or not 0 <= endpoint["port"] <= 65535
                or endpoint.get("bind") not in ("wildcard", "loopback", "specific")
                or endpoint.get("family") not in ("ipv4", "ipv6")
                or row.get("protocol") not in ("tcp", "tcp6", "udp", "udp6")
                or (row.get("service") is not None and not isinstance(row.get("service"), str))):
            return _unknown("Local service inventory contains a malformed endpoint.")
    return _result(
        FindingStatus.PASS,
        "Local listening service metadata was collected; {} socket(s) were reported.".format(count),
        Confidence.MEDIUM,
        "Only a fixed set of common service ports receives labels; unknown ports remain unlabeled. Listener presence is not itself a vulnerability.",
    )


def _pr006(rule, items, context):
    data = _data(items)
    records = data.get("items")
    if (data.get("complete") is not True or not isinstance(records, list)
            or not records):
        return _unknown("System log configuration metadata is missing or incomplete.")
    allowed = {"journald.conf", "journald.conf.d", "rsyslog.conf", "rsyslog.d"}
    for item in records:
        if (not isinstance(item, dict) or item.get("path_label") not in allowed
                or not isinstance(item.get("exists"), bool)):
            return _unknown("System log configuration metadata contains an unexpected record.")
        if item["exists"] and (not isinstance(item.get("mode"), int)
                               or isinstance(item.get("mode"), bool)
                               or not isinstance(item.get("owner_uid"), int)
                               or isinstance(item.get("owner_uid"), bool)):
            return _unknown("Existing log configuration metadata is incomplete.")
    return _result(FindingStatus.PASS,
                   "System log configuration file metadata was collected.",
                   Confidence.LOW,
                   "Configuration contents and logging destinations were not read; this is metadata availability only.")


def _pr007(rule, items, context):
    data = _data(items)
    records = data.get("items")
    count = data.get("sources_examined")
    if (data.get("complete") is not True or not isinstance(records, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(records) or count < 1):
        return _unknown("Telemetry configuration inventory is missing or incomplete.")
    seen = set()
    for item in records:
        if (not isinstance(item, dict) or not isinstance(item.get("source_id"), str)
                or not item["source_id"] or item["source_id"] in seen
                or not isinstance(item.get("config_present"), bool)
                or item.get("metadata_only") is not True):
            return _unknown("Telemetry configuration inventory contains malformed or duplicate records.")
        seen.add(item["source_id"])
    return _result(FindingStatus.PASS,
                   "Allowlisted telemetry configuration metadata was inventoried.",
                   Confidence.LOW,
                   "No configuration contents, identifiers beyond source labels, or network telemetry were collected; presence does not establish active telemetry.")


def _pr010(rule, items, context):
    data = _data(items)
    records, count = data.get("items"), data.get("count")
    if (data.get("complete") is not True or not isinstance(records, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(records)):
        return _unknown("Removable-media mount inventory is missing or incomplete.")
    for item in records:
        if (not isinstance(item, dict)
                or item.get("removable") is not True
                or not isinstance(item.get("mountpoint_label"), str)
                or not isinstance(item.get("filesystem_type"), str)):
            return _unknown("Removable-media mount inventory contains a malformed record.")
    return _result(FindingStatus.PASS,
                   "Removable-media mount metadata was collected; {} mount(s) were reported.".format(count),
                   Confidence.LOW,
                   "Device paths, volume labels, file contents, and mount source identifiers are not required; this does not assess device trust or encryption.")


def _pr011(rule, items, context):
    data = _data(items)
    records, count = data.get("items"), data.get("count")
    if (data.get("complete") is not True or not isinstance(records, list)
            or not isinstance(count, int) or isinstance(count, bool)
            or count != len(records)):
        return _unknown("Remote-filesystem mount inventory is missing or incomplete.")
    allowed = ("nfs", "nfs4", "cifs", "smb3", "sshfs", "fuse.sshfs", "9p", "ceph", "glusterfs")
    for item in records:
        if (not isinstance(item, dict)
                or item.get("filesystem_type") not in allowed
                or not isinstance(item.get("mountpoint_label"), str)):
            return _unknown("Remote-filesystem inventory contains an unexpected record.")
    return _result(FindingStatus.PASS,
                   "Remote-filesystem mount metadata was collected; {} mount(s) were reported.".format(count),
                   Confidence.LOW,
                   "Remote hostnames, share names, credentials, and file contents are not collected; protocol security and server trust were not assessed.")


def _pr012(rule, items, context):
    data = _data(items)
    keys = data.get("settings_present")
    status = data.get("source_status")
    if (status != "available" or not isinstance(keys, list)
            or not all(isinstance(key, str) and key in
                       ("SystemMaxUse", "SystemKeepFree", "SystemMaxFileSize", "MaxRetentionSec")
                       for key in keys)):
        return _unknown("Log-retention configuration metadata is missing, unavailable, or malformed.")
    if len(set(keys)) != len(keys):
        return _unknown("Log-retention metadata contains duplicate setting names.")
    return _result(FindingStatus.PASS,
                   "Allowlisted log-retention setting names were inventoried.",
                   Confidence.LOW,
                   "Setting values and log contents were not collected; this does not determine actual retention duration or storage consumption.")


def _pr001(rule, items, context):
    data = _data(items)
    if data.get("home_exists") is not True or not isinstance(data.get("mode"), int):
        return _unknown("Home directory metadata is missing or invalid.")
    return _result(FindingStatus.PASS, "Home directory metadata was collected.", Confidence.HIGH)


def _pr002(rule, items, context):
    data = _data(items)
    mode = data.get("mode")
    if not isinstance(mode, int) or isinstance(mode, bool) or mode < 0 or mode > 0o7777:
        return _unknown("Home directory permission metadata is missing or invalid.")
    # Read/write access can expose directory entries or permit modification.
    # Execute-only access permits traversal when a name is already known, but
    # does not by itself permit listing the directory or creating entries.
    if mode & 0o066:
        return _result(
            FindingStatus.FAIL,
            "Home directory grants group or other users read or write permission.",
            Confidence.HIGH,
            "Review whether shared read/write access is intentional; execute-only traversal is assessed separately.",
        )
    if mode & 0o011:
        return _result(
            FindingStatus.PASS,
            "Home directory grants no group/other read or write access; execute-only traversal is permitted.",
            Confidence.HIGH,
            "Group/other execute permission can allow access to a known child path when that child's own permissions permit it.",
        )
    return _result(
        FindingStatus.PASS,
        "Home directory grants no group or other access.",
        Confidence.HIGH,
    )


def _pr003(rule, items, context):
    names = _data(items).get("names")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        return _unknown("Environment variable name inventory is malformed.")
    return _result(
        FindingStatus.PASS,
        "Environment variable names were collected without collecting their values.",
        Confidence.HIGH,
        "This check validates data minimization, not whether individual variable names disclose information.",
    )


def _pr004(rule, items, context):
    found = _metadata_items(items)
    if found is None:
        return _unknown("Sensitive-path metadata is malformed.")
    sensitive = [item for item in found if item["path_label"] in (".ssh", ".gnupg")]
    if not sensitive:
        return _unknown("No SSH or GnuPG directory metadata was available.")
    for item in sensitive:
        if not item.get("is_directory"):
            return _result(FindingStatus.FAIL, item["path_label"] + " exists but is not a directory.", Confidence.MEDIUM)
        if item["mode"] & 0o077:
            return _result(FindingStatus.FAIL, item["path_label"] + " grants group or other access.", Confidence.HIGH)
    return _result(FindingStatus.PASS, "Discovered SSH/GnuPG directories have no group or other permission bits.", Confidence.HIGH)


def _pr005(rule, items, context):
    found = _metadata_items(items)
    if found is None:
        return _unknown("Shell history metadata is malformed.")
    if not found:
        return _unknown("No shell history file metadata was available.")
    if any(item["path_label"] not in (".bash_history", ".zsh_history") for item in found):
        return _unknown("Unexpected path label in shell history metadata.")
    for item in found:
        if item["mode"] & 0o077:
            return _result(FindingStatus.FAIL, "A discovered shell history file grants group or other access.", Confidence.HIGH)
    return _result(FindingStatus.PASS, "Discovered shell history files have no group or other permission bits.", Confidence.HIGH)


def _pr008(rule, items, context):
    found = _metadata_items(items)
    if found is None or len(found) != 1 or found[0]["path_label"] != ".config/autostart":
        return _unknown("Autostart directory metadata is missing, malformed, or references an unexpected path.")
    item = found[0]
    if not item.get("is_directory"):
        return _result(FindingStatus.FAIL, "The XDG autostart path is not a directory.", Confidence.MEDIUM)
    if item["mode"] & 0o022:
        return _result(FindingStatus.FAIL, "The XDG autostart directory is writable by group or others.", Confidence.HIGH)
    return _result(
        FindingStatus.PASS,
        "XDG autostart directory is not writable by group or others.",
        Confidence.MEDIUM,
        "Autostart entry contents and executable targets were not inspected.",
    )


def _pr009(rule, items, context):
    paths = _data(items)
    expected = ("/tmp", "/var/tmp")
    if not all(path in paths and isinstance(paths[path], dict) for path in expected):
        return _unknown("Metadata for both temporary directories is required.")
    for path in expected:
        item = paths[path]
        mode = item.get("mode")
        if not isinstance(mode, int) or not item.get("is_directory"):
            return _unknown("Temporary directory metadata is invalid for " + path)
        if item.get("owner_uid") != 0:
            return _result(FindingStatus.FAIL, path + " is not owned by UID 0.", Confidence.HIGH)
        if mode & 0o022 and not mode & 0o1000:
            return _result(FindingStatus.FAIL, path + " is group/other writable without the sticky bit.", Confidence.HIGH)
    return _result(
        FindingStatus.PASS,
        "Both temporary directories are root-owned and any group/other writable directory has the sticky bit.",
        Confidence.HIGH,
    )


def _not_implemented(rule, items, context):
    return _unknown(
        "The required source is collected, but a validated policy predicate is not implemented for this rule."
    )


def _fw013(rule, items, context):
    data = _data(items)
    services = data.get("services")
    unit_services = data.get("unit_services")
    unit_sockets = data.get("unit_sockets")
    processes = data.get("processes")
    listeners = data.get("listeners")

    if not isinstance(services, dict):
        return _unknown("The fixed Samba service-state evidence is missing or malformed.")
    for name in ("smb", "nmb"):
        service = services.get(name)
        if not isinstance(service, dict):
            return _unknown("Samba {} service state is missing or malformed.".format(name))
        if service.get("load_state") not in ("loaded", "not-found", "masked"):
            return _unknown("Samba {} service load state is invalid.".format(name))
        if service.get("active_state") != "inactive":
            return _unknown(
                "A primary Samba service is not confirmed inactive; server presence requires review."
            )

    for label, inventory in (("service", unit_services), ("socket", unit_sockets)):
        if not isinstance(inventory, dict) or not isinstance(inventory.get("units"), list):
            return _unknown("The SMB-related systemd {} inventory is missing or malformed.".format(label))
        if (not isinstance(inventory.get("count"), int)
                or isinstance(inventory.get("count"), bool)
                or inventory["count"] != len(inventory["units"])
                or not isinstance(inventory.get("malformed_lines"), int)
                or inventory["malformed_lines"] != 0):
            return _unknown("The SMB-related systemd {} inventory is incomplete.".format(label))
        for unit in inventory["units"]:
            if not isinstance(unit, dict) or not isinstance(unit.get("unit"), str):
                return _unknown("The SMB-related systemd {} inventory contains malformed data.".format(label))
            if unit.get("active_state") != "inactive":
                return _unknown("An SMB-related systemd {} unit is not inactive.".format(label))

    if not isinstance(processes, dict) or not isinstance(processes.get("processes"), list):
        return _unknown("The SMB server process inventory is missing or malformed.")
    if (not isinstance(processes.get("process_count"), int)
            or isinstance(processes.get("process_count"), bool)
            or processes["process_count"] != len(processes["processes"])
            or not all(isinstance(name, str) for name in processes["processes"])):
        return _unknown("The SMB server process inventory count is invalid.")
    if processes["processes"]:
        return _unknown("A known SMB server process is present; its configuration and exposure require review.")

    if not isinstance(listeners, dict) or not isinstance(listeners.get("listeners"), list):
        return _unknown("The SMB listener inventory is missing or malformed.")
    if (not isinstance(listeners.get("listener_count"), int)
            or isinstance(listeners.get("listener_count"), bool)
            or listeners["listener_count"] != len(listeners["listeners"])):
        return _unknown("The SMB listener inventory count is invalid.")
    if listeners["listeners"]:
        return _unknown("A standard SMB or NetBIOS listener port is open locally; its exposure requires review.")

    return _result(
        FindingStatus.PASS,
        "No active SMB-related systemd unit, known SMB server process, or standard SMB listener was found in the inspected inventories.",
        Confidence.MEDIUM,
        "The check covers fixed systemd service/socket inventories, an allowlist of daemon process names, and TCP 139/445 plus UDP 137/138. It does not inspect Samba configuration or shares, custom daemons with other names, non-standard SMB ports, or remote network exposure.",
    )


EVALUATORS = {
    "FW-001": _fw001,
    "FW-002": _fw002,
    "FW-003": _fw003,
    "FW-004": _fw004,
    "FW-005": _fw005,
    "FW-006": _fw006,
    "FW-007": _fw007,
    "FW-008": _fw008,
    "FW-009": _fw009,
    "FW-010": _fw010,
    "FW-011": _fw011,
    "FW-012": _fw012,
    "FW-013": _fw013,
    "NW-001": _nw001,
    "NW-002": _nw002,
    "NW-003": _nw003,
    "NW-004": _nw004,
    "NW-005": _nw005,
    "NW-006": _nw006,
    "NW-007": _nw007,
    "NW-008": _nw008,
    "NW-009": _nw009,
    "NW-010": _nw010,
    "NW-011": _nw011,
    "NW-012": _nw012,
    "PR-001": _pr001,
    "PR-002": _pr002,
    "PR-003": _pr003,
    "PR-004": _pr004,
    "PR-005": _pr005,
    "PR-006": _pr006,
    "PR-007": _pr007,
    "PR-008": _pr008,
    "PR-009": _pr009,
    "PR-010": _pr010,
    "PR-011": _pr011,
    "PR-012": _pr012,
}


def evaluator_for(rule_id):
    """Return the fixed evaluator for a catalog ID; never accept user code."""
    return EVALUATORS.get(rule_id, _not_implemented)
