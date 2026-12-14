# P50.34 — Isolated test environment capability inventory

Status: read-only inventory and harmless namespace/session smoke tests on Simple Linux 10.4 (ALT p10), host `webdev`. No packages were installed and no VM/container was created or started.

## Findings

### Available

- **VirtualBox 7.1.16**: `VBoxManage` and `VirtualBox` are installed. `VBoxManage list hostinfo` works; hardware virtualization is supported. `VBoxManage list vms` returned no registered VMs. Nested paging and nested hardware virtualization are reported unsupported by the host CPU/firmware configuration.
- **KVM**: `/dev/kvm` exists and is readable/writable by the current user; `kvm` and `kvm_intel` modules are loaded; CPU exposes `vmx`.
- **Podman 4.9.5**: CLI is installed. Runtime/storage operation was intentionally not attempted because even read-oriented Podman commands may initialize user storage/configuration; rootless container execution is therefore not yet confirmed.
- **D-Bus 1.14.10**: `dbus-daemon` and `dbus-run-session` are installed. A private session-bus smoke test succeeded and returned a D-Bus ID. This only confirms private session-bus operation, not a private system bus or Polkit integration.
- **Bubblewrap 0.13.1**: installed. A harmless smoke test using user, PID and network namespaces, read-only root bind, private `/proc`, `/dev`, and temporary `/tmp` completed with exit code 0.
- **User namespaces**: `unshare -Ur true` succeeded; `/proc/sys/kernel/unprivileged_userns_clone` reports `1`.

### Present but currently unusable / incomplete

- **Docker CLI**: `/usr/local/bin/docker` is an installed Docker Desktop binary, but invocation fails with `exec: "com.docker.cli": executable file not found in $PATH`. `docker --version`, context listing, and read-only daemon info did not work. Docker Desktop package files exist under `/opt/docker-desktop`, but the expected `com.docker.cli` command is not available on PATH.
- **QEMU system emulator**: `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-img`, `virt-install`, `virsh`, `containerd`, `nerdctl`, and `systemd-nspawn` were not found. Only `qemu-aux` and `qemu-guest-agent` packages are installed; they do not provide a usable QEMU system emulator here.

## Resource constraints

- RAM: 7.7 GiB total, approximately 4.5 GiB available at inspection time.
- `/home`: 198 GiB total, approximately 180 GiB available.
- Root filesystem `/`: 25 GiB total, approximately 2.9 GiB available (88% used).
- CPU: Intel Core i5-7200U, 4 logical processors, 2 cores; hardware virtualization available, nested virtualization features reported unavailable.

## Recommendation

The most practical next path for a disposable Polkit test machine is **VirtualBox**, because it is installed and its host interface responds. No VM is currently registered. KVM is accessible, but QEMU system binaries are absent. Bubblewrap plus a private D-Bus session is useful for unprivileged parser/protocol tests, but it is not sufficient by itself to claim faithful system Polkit authorization behavior: the live `polkitd` remains root-owned and attached to the system bus, and no isolated Polkit system daemon was started.

Before creating a VM, separately approve a stage to inspect available installation media and VirtualBox storage/network configuration. Do not download an OS image or create a VM without explicit approval.

## Non-actions

- No VM created, started, or modified.
- No container or image pulled or started.
- No package installation/removal/update.
- No Docker Desktop restart or configuration change.
- No Polkit policy/rule/service/system-bus change.
- No root, sudo, pkexec, network download, Git commit, publication, or deployment.
