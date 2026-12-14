"""Explicit ALTRepo advisory refresh and safe local cache handling.

The normal audit path reads this cache only; it never opens a network connection.
"""
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen


API_URL = "https://rdb.altlinux.org/api/errata/find_erratas"
SUPPORTED_BRANCHES = ("p10",)
PAGE_SIZE = 100
MAX_PAGES = 500
MAX_PAGE_BYTES = 8 * 1024 * 1024
MAX_CACHE_BYTES = 16 * 1024 * 1024
MAX_CACHE_AGE_SECONDS = 7 * 24 * 60 * 60
SCHEMA_VERSION = 1
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$")
_RPM_COMPONENT = re.compile(r"^[A-Za-z0-9._+~^-]{1,256}$")
_ERRATA_ID = re.compile(r"^ALT-PU-[0-9]{4}-[0-9]+-[0-9]+$")


class AdvisoryCacheError(Exception):
    """Raised when the official feed or local cache cannot be trusted."""


class AdvisoryCacheStaleError(AdvisoryCacheError):
    """Raised when a valid cache is outside the accepted freshness window."""


def _utc_now():
    return datetime.now(timezone.utc)


def _parse_timestamp(value):
    if not isinstance(value, str) or not value:
        raise AdvisoryCacheError("timestamp is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise AdvisoryCacheError("timestamp is malformed")
    if parsed.tzinfo is None:
        raise AdvisoryCacheError("timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


def rpmvercmp(left, right):
    """Compare RPM version/release strings using RPM segment ordering."""
    if not isinstance(left, str) or not isinstance(right, str):
        raise ValueError("RPM versions must be strings")
    a, b = left, right
    i = j = 0
    while i < len(a) or j < len(b):
        if ((i < len(a) and a[i] == "~")
                or (j < len(b) and b[j] == "~")):
            if i < len(a) and a[i] == "~" and j < len(b) and b[j] == "~":
                i += 1
                j += 1
                continue
            return -1 if i < len(a) and a[i] == "~" else 1
        if ((i < len(a) and a[i] == "^")
                or (j < len(b) and b[j] == "^")):
            if i < len(a) and a[i] == "^" and j < len(b) and b[j] == "^":
                i += 1
                j += 1
                continue
            if i < len(a) and a[i] == "^":
                return 1 if j >= len(b) else -1
            return -1 if i >= len(a) else 1

        while i < len(a) and not a[i].isalnum():
            i += 1
        while j < len(b) and not b[j].isalnum():
            j += 1
        if i >= len(a) or j >= len(b):
            break

        is_num_a = a[i].isdigit()
        is_num_b = b[j].isdigit()
        start_i, start_j = i, j
        if is_num_a:
            while i < len(a) and a[i].isdigit():
                i += 1
        else:
            while i < len(a) and a[i].isalpha():
                i += 1
        if is_num_b:
            while j < len(b) and b[j].isdigit():
                j += 1
        else:
            while j < len(b) and b[j].isalpha():
                j += 1

        segment_a = a[start_i:i]
        segment_b = b[start_j:j]
        if is_num_a and not is_num_b:
            return 1
        if is_num_b and not is_num_a:
            return -1
        if is_num_a:
            segment_a = segment_a.lstrip("0") or "0"
            segment_b = segment_b.lstrip("0") or "0"
            if len(segment_a) != len(segment_b):
                return 1 if len(segment_a) > len(segment_b) else -1
        if segment_a != segment_b:
            return 1 if segment_a > segment_b else -1

    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def compare_evr(left, right):
    """Compare (epoch, version, release) tuples."""
    epoch_left, version_left, release_left = left
    epoch_right, version_right, release_right = right
    if epoch_left != epoch_right:
        return 1 if epoch_left > epoch_right else -1
    result = rpmvercmp(version_left, version_right)
    return result if result else rpmvercmp(release_left, release_right)


def advisory_cache_path(branch):
    if branch not in SUPPORTED_BRANCHES:
        raise AdvisoryCacheError("unsupported ALT Linux branch")
    root = os.environ.get("XDG_CACHE_HOME")
    if not root:
        root = os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(
        os.path.abspath(root), "freedom-check",
        "altlinux-{}-security-advisories.json".format(branch),
    )


def _reject_symlink_components(path):
    current = os.path.sep
    for part in os.path.abspath(path).split(os.path.sep):
        if not part:
            continue
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise AdvisoryCacheError("cache path contains a symlink component")


def _validate_package_entry(item):
    if not isinstance(item, dict):
        raise AdvisoryCacheError("cache package entry is malformed")
    name = item.get("name")
    version = item.get("version")
    release = item.get("release")
    errata_id = item.get("errata_id")
    epoch = item.get("epoch")
    vuln_count = item.get("vulnerability_count")
    if not isinstance(name, str) or not _PACKAGE_NAME.fullmatch(name):
        raise AdvisoryCacheError("cache package name is invalid")
    if not isinstance(version, str) or not _RPM_COMPONENT.fullmatch(version):
        raise AdvisoryCacheError("cache package version is invalid")
    if not isinstance(release, str) or not _RPM_COMPONENT.fullmatch(release):
        raise AdvisoryCacheError("cache package release is invalid")
    if not isinstance(errata_id, str) or not _ERRATA_ID.fullmatch(errata_id):
        raise AdvisoryCacheError("cache errata ID is invalid")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch != 0:
        raise AdvisoryCacheError("cache package epoch is unsupported")
    if not isinstance(vuln_count, int) or isinstance(vuln_count, bool) or vuln_count < 1:
        raise AdvisoryCacheError("cache vulnerability count is invalid")
    return item


def _validate_cache(data, branch, now=None):
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise AdvisoryCacheError("cache schema is unsupported")
    if data.get("source_url") != API_URL or data.get("branch") != branch:
        raise AdvisoryCacheError("cache source or branch does not match")
    if data.get("complete") is not True:
        raise AdvisoryCacheError("cache is not marked complete")
    retrieved = _parse_timestamp(data.get("retrieved_at"))
    current = now or _utc_now()
    if current.tzinfo is None:
        raise AdvisoryCacheError("validation time has no timezone")
    age = (current.astimezone(timezone.utc) - retrieved).total_seconds()
    if age < -300 or age > MAX_CACHE_AGE_SECONDS:
        raise AdvisoryCacheStaleError("cache is stale or has a future timestamp")
    packages = data.get("packages")
    if not isinstance(packages, list) or len(packages) > 50000:
        raise AdvisoryCacheError("cache package inventory is invalid")
    names = set()
    for item in packages:
        _validate_package_entry(item)
        if item["name"] in names:
            raise AdvisoryCacheError("cache contains duplicate package names")
        names.add(item["name"])
    return data, int(max(0, age))


def load_advisory_cache(branch="p10"):
    """Read a fresh, owner-only cache without any network access."""
    path = advisory_cache_path(branch)
    try:
        _reject_symlink_components(path)
        directory_info = os.lstat(os.path.dirname(path))
        if (not stat.S_ISDIR(directory_info.st_mode)
                or directory_info.st_uid != os.getuid()
                or directory_info.st_mode & 0o077):
            return None, "SECURITY_ADVISORY_CACHE_UNSAFE", None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, "SECURITY_ADVISORY_CACHE_MISSING", None
    except AdvisoryCacheError:
        return None, "SECURITY_ADVISORY_CACHE_UNSAFE", None
    except OSError:
        return None, "SECURITY_ADVISORY_CACHE_UNSAFE", None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > MAX_CACHE_BYTES):
            return None, "SECURITY_ADVISORY_CACHE_UNSAFE", None
        with os.fdopen(fd, "rb") as handle:
            fd = None
            raw = handle.read(MAX_CACHE_BYTES + 1)
        if len(raw) > MAX_CACHE_BYTES:
            return None, "SECURITY_ADVISORY_CACHE_UNSAFE", None
        data = json.loads(raw.decode("utf-8"))
        data, age = _validate_cache(data, branch)
    except AdvisoryCacheStaleError:
        return None, "SECURITY_ADVISORY_CACHE_STALE", None
    except (OSError, UnicodeError, ValueError, AdvisoryCacheError):
        return None, "SECURITY_ADVISORY_CACHE_INVALID", None
    finally:
        if fd is not None:
            os.close(fd)
    return data, None, age


def _write_cache(path, data):
    directory = os.path.dirname(path)
    _reject_symlink_components(directory)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    dir_info = os.lstat(directory)
    if (not stat.S_ISDIR(dir_info.st_mode) or stat.S_ISLNK(dir_info.st_mode)
            or dir_info.st_uid != os.getuid() or dir_info.st_mode & 0o077):
        raise AdvisoryCacheError("cache directory ownership or permissions are unsafe")
    payload = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(payload) > MAX_CACHE_BYTES:
        raise AdvisoryCacheError("advisory cache exceeds the size limit")
    fd, temp_path = tempfile.mkstemp(prefix=".advisory-cache-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def _fetch_page(branch, page, opener):
    query = urlencode({
        "branch": branch, "type": "packages", "page": page,
        "limit": PAGE_SIZE, "state": "all", "public_only": "true",
    })
    request = Request(
        API_URL + "?" + query,
        headers={
            "User-Agent": "FreedomCheck-advisory-refresh/1",
            "Accept": "application/json",
        },
    )
    try:
        response = opener(request, timeout=20)
    except HTTPError as error:
        if error.code == 404 and page > 1:
            return None
        raise AdvisoryCacheError("ALTRepo returned HTTP {}".format(error.code))
    except (URLError, OSError, TimeoutError) as error:
        raise AdvisoryCacheError("ALTRepo request failed: {}".format(type(error).__name__))
    try:
        status = getattr(response, "status", 200)
        if status != 200:
            raise AdvisoryCacheError("ALTRepo returned HTTP {}".format(status))
        final_url = getattr(response, "geturl", lambda: request.full_url)()
        final_parts = urlsplit(final_url)
        if (final_parts.scheme != "https"
                or final_parts.hostname != "rdb.altlinux.org"
                or final_parts.path != "/api/errata/find_erratas"):
            raise AdvisoryCacheError("ALTRepo redirected outside the fixed HTTPS endpoint")
        raw = response.read(MAX_PAGE_BYTES + 1)
    finally:
        close = getattr(response, "close", None)
        if close:
            close()
    if len(raw) > MAX_PAGE_BYTES:
        raise AdvisoryCacheError("ALTRepo page exceeds the response size limit")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise AdvisoryCacheError("ALTRepo returned invalid JSON")
    if not isinstance(data, dict):
        raise AdvisoryCacheError("ALTRepo response is malformed")
    request_args = data.get("request_args")
    if (not isinstance(request_args, dict)
            or request_args.get("branch") != branch
            or request_args.get("type") != "packages"
            or request_args.get("page") != page
            or request_args.get("limit") != PAGE_SIZE
            or request_args.get("state") != "all"
            or request_args.get("public_only") is not True):
        raise AdvisoryCacheError("ALTRepo request metadata does not match")
    rows = data.get("erratas")
    length = data.get("length")
    if (not isinstance(rows, list) or not isinstance(length, int)
            or isinstance(length, bool) or length != len(rows)
            or length > PAGE_SIZE):
        raise AdvisoryCacheError("ALTRepo page inventory is inconsistent")
    return rows


def _latest_security_packages(rows, branch, packages):
    for record in rows:
        if not isinstance(record, dict):
            raise AdvisoryCacheError("ALTRepo errata record is malformed")
        if record.get("branch") != branch or record.get("eh_type") != "task":
            raise AdvisoryCacheError("ALTRepo returned a record outside the package-task branch feed")
        if not isinstance(record.get("is_discarded"), bool):
            raise AdvisoryCacheError("ALTRepo errata discard state is malformed")
        if record["is_discarded"]:
            continue
        errata_id = record.get("errata_id")
        if not isinstance(errata_id, str) or not _ERRATA_ID.fullmatch(errata_id):
            raise AdvisoryCacheError("ALTRepo errata ID is invalid")
        vulnerabilities = record.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise AdvisoryCacheError("ALTRepo vulnerability inventory is malformed")
        vuln_count = 0
        for item in vulnerabilities:
            if (not isinstance(item, dict)
                    or not isinstance(item.get("id"), str)
                    or item.get("type") not in ("bug", "vuln")):
                raise AdvisoryCacheError("ALTRepo vulnerability reference is malformed")
            if item["type"] == "vuln":
                vuln_count += 1
        if not vuln_count:
            continue
        package_rows = record.get("packages")
        if not isinstance(package_rows, list) or not package_rows:
            raise AdvisoryCacheError("Security erratum has no package records")
        for package in package_rows:
            if not isinstance(package, dict):
                raise AdvisoryCacheError("ALTRepo package record is malformed")
            name = package.get("pkg_name")
            version = package.get("pkg_version")
            release = package.get("pkg_release")
            if (not isinstance(name, str) or not _PACKAGE_NAME.fullmatch(name)
                    or not isinstance(version, str) or not _RPM_COMPONENT.fullmatch(version)
                    or not isinstance(release, str) or not _RPM_COMPONENT.fullmatch(release)):
                raise AdvisoryCacheError("ALTRepo package version record is invalid")
            candidate = {
                "name": name, "epoch": 0, "version": version, "release": release,
                "errata_id": errata_id, "vulnerability_count": vuln_count,
            }
            previous = packages.get(name)
            if previous is None or compare_evr(
                (0, version, release),
                (previous["epoch"], previous["version"], previous["release"]),
            ) > 0:
                packages[name] = candidate


def refresh_advisory_cache(branch="p10", opener=None, now=None):
    """Fetch the public ALTRepo p10 package errata and atomically cache security fixes."""
    if branch not in SUPPORTED_BRANCHES:
        raise AdvisoryCacheError("unsupported ALT Linux branch")
    opener = opener or urlopen
    packages = {}
    fetched_records = 0
    for page in range(1, MAX_PAGES + 1):
        rows = _fetch_page(branch, page, opener)
        if rows is None:
            break
        fetched_records += len(rows)
        if fetched_records > 100000:
            raise AdvisoryCacheError("ALTRepo returned too many errata records")
        _latest_security_packages(rows, branch, packages)
        if len(rows) < PAGE_SIZE:
            break
    else:
        raise AdvisoryCacheError("ALTRepo pagination limit exceeded")
    current = now or _utc_now()
    if current.tzinfo is None:
        raise AdvisoryCacheError("refresh time has no timezone")
    timestamp = current.astimezone(timezone.utc).isoformat()
    data = {
        "schema_version": SCHEMA_VERSION,
        "source_url": API_URL,
        "branch": branch,
        "retrieved_at": timestamp,
        "complete": True,
        "errata_records_scanned": fetched_records,
        "packages": sorted(packages.values(), key=lambda item: item["name"]),
    }
    _validate_cache(data, branch, current)
    _write_cache(advisory_cache_path(branch), data)
    return data
