# Security Policy

## Supported Versions

Sabik is currently in `v0.1.x` early release. Security fixes are applied to the `main` branch and the latest `0.1.x` release.

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security issue — particularly a sandbox escape, C++20 codegen memory-safety bug, or command-injection bug in the CLI/compiler — please **do not** open a public GitHub issue.

Instead:
1. Use GitHub's **Private Vulnerability Reporting** (Security Advisories) on this repository if enabled, or
2. Email the maintainer directly at `xarhang@hotmail.com` with:
   - A minimal `.pys` or `.py` reproducer
   - Your OS, kernel version (`uname -a`), Python version (`python3 --version`), and `sabik --version`
   - Expected vs. actual behavior

You can expect an acknowledgment within 72 hours.

---

## Sandbox Threat Model (`sabik run --sandbox`)

Sabik's `--sandbox` mode is designed to limit accidental damage and common exfiltration paths when running untrusted or AI-generated Python scripts. It is **not** a substitute for a hardware VM (such as Firecracker or gVisor) when running hostile multi-tenant workloads.

### What `--sandbox` enforces on Linux (`x86_64` and `aarch64`)

All kernel restrictions are applied inside a forked child process (`pre_exec`) so the parent `pys` or `sabik mcp` process is never affected:

1. **Environment scrubbing:** Clears inherited environment variables (`env_clear`), passing only minimal safe runtime variables (`PATH`, `HOME` redirected to the sandbox temp dir).
2. **Resource limits (`setrlimit`):** Caps virtual address space, CPU time, and process/file descriptors.
3. **Filesystem isolation (Landlock LSM):** Denies writes outside explicitly allowed paths and restricts reads to system runtime libraries and `--allow-read` paths.
4. **Network isolation (Seccomp-BPF + Landlock):**
   - When `--allow-net` is **omitted**, a Seccomp-BPF filter blocks `socket()` syscalls (preventing TCP, UDP, and UNIX domain sockets) and blocks `ptrace()`.
   - When `--allow-net` is **passed**, Landlock TCP port rules still apply where supported by the host kernel.
5. **Closure-isolated audit hook:** Installs an immediately-invoked, deleted Python `sys.addaudithook` closure capturing immutable allowlists and real stdlib functions (`realpath`, `fspath`, `O_*` flags) — blocking tampering, symlink write escapes, `ctypes`/`_ctypes`/`cffi`/`_winapi`, subprocess/spawn, `winreg` mutations, and network events when `--allow-net` is omitted.

### Cross-OS Sandbox Enforcement Matrix

| OS | OS / Kernel Controls | Runtime Controls |
|---|---|---|
| **Linux (`x86_64` / `aarch64`)** | Landlock LSM (inode FS/TCP), Seccomp-BPF (`socket`/`socketpair`/`ptrace`/`io_uring`/`memfd_create`/`execveat`/`process_vm_*`/`userfaultfd`/`bpf`/`unshare`/`mount`/`x32`), `setrlimit` (`CPU`/`AS`/`FSIZE`/`NOFILE`) | `env_clear` + closure-isolated `sys.addaudithook` (`os.popen`/`kill`/`fcntl.ioctl`, extended network/FS events) |
| **macOS** | Tightened Seatbelt (`sandbox-exec`: blocks `$HOME`, non-Python `process-exec`, and network when `--allow-net` omitted), `setrlimit` (`CPU`/`FSIZE`/`NOFILE`), parent wall-clock (`124`) & RSS memory (`137`) watchdog | `env_clear` + `sys.addaudithook` |
| **Windows** | Kernel **AppContainer** (`SECURITY_CAPABILITIES`: blocks outbound network without `internetClient` SID + minimal NTFS ACLs; automatic fallback if host Python dir lacks AppContainer ACLs) + Full **Job Object** (`PROCESS_MEMORY`, `JOB_MEMORY`, `ACTIVE_PROCESS=4`, `UI_RESTRICTIONS`, `KILL_ON_JOB_CLOSE`) + wall-clock timeout watchdog (`124`) | `env_clear` + `sys.addaudithook` |

### Known Limitations & Out-of-Scope Threats

- **Syscall filtering on macOS / Windows:** Only Linux provides unprivileged `Seccomp-BPF` syscall filtering. macOS uses `sandbox-exec` (deprecated by Apple, though still active on macOS), and Windows relies on AppContainer + Job Object + audit hooks (with graceful fallback to Job Object + audit hooks if host Python lacks AppContainer ACLs).
- **Older Linux kernels:** Landlock requires Linux 5.13+ (TCP rules require ABI v4+ / Linux 6.7+). If the kernel lacks Landlock support, Sabik logs a warning rather than silently claiming full isolation.
- **CPython interpreter CVEs & side-channels:** Memory-corruption bugs inside CPython itself or hardware side-channels (Spectre/Meltdown) are outside the scope of process-level Landlock/Seccomp sandboxing.
- **C++20 compiler invocation:** Codegen invokes the local C++ compiler (`g++` / `clang++` / `zig c++`) outside the sandbox on generated C++20 source. Any bug in the C++ emitter that allows injecting arbitrary C++ code from `.pys` source is treated as a high-severity security vulnerability.
