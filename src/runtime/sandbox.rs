use crate::backend_py::transformer::emit_runtime_python;
use crate::diagnostics::{CheckReport, Severity};
use crate::frontend::compile_source;
use crate::project::config::{discover_project, resolve_python_interpreter};
use crate::runtime::executor::{remap_traceback, ExecOutput};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SBX_NONCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
    pub allow_net: bool,
    pub allow_env: Vec<String>,
    pub max_time_ms: u64,
    pub max_mem_mb: u64,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            allow_net: false,
            allow_env: Vec::new(),
            max_time_ms: 5000,
            max_mem_mb: 512,
        }
    }
}

/// Execute a `.pys` or `.py` file inside an isolated child sandbox:
/// 1. Parent `pys` / `pys mcp` process is NEVER restricted (`restrict_self()` is ONLY called in child `pre_exec`),
/// 2. `Command::env_clear()` scrubs all host secrets unless explicitly listed in `policy.allow_env`,
/// 3. Linux Kernel Landlock LSM restricts filesystem reads/writes/execs to Python runtime + allowlists,
/// 4. Linux Kernel Seccomp-BPF blocks `SYS_socket` (UDP, TCP, UNIX sockets) & `SYS_ptrace` when `!allow_net`,
/// 5. POSIX `setrlimit` caps CPU seconds & address space, and Python `sys.addaudithook` blocks `ctypes`/`cffi`.
pub fn execute_in_sandbox(
    file: &Path,
    args: &[String],
    policy: &SandboxPolicy,
    force_strict: bool,
) -> Result<ExecOutput> {
    let source = std::fs::read_to_string(file)
        .with_context(|| format!("Failed to read '{}'", file.display()))?;
    let compiled = compile_source(file, &source, force_strict);

    if compiled
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        let report = CheckReport::new(file.display().to_string(), compiled.diagnostics);
        return Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: report.format_human(Some(&source)),
        });
    }

    let (project_root, _) = discover_project(file);
    let python_bin = resolve_python_interpreter(&project_root);
    let hir = compiled.hir.expect("HIR exists");
    let transformed = emit_runtime_python(&hir, &source, &compiled.lowered_parse_source);

    // Write script to an isolated per-invocation temp directory (PID + AtomicU64 prevents collisions)
    let seq = SBX_NONCE.fetch_add(1, Ordering::Relaxed);
    let nonce = format!(
        "pys_sbx_{}_{}_{}",
        std::process::id(),
        seq,
        &hir.hashes.source_sha256[..10]
    );
    let sbx_dir = std::env::temp_dir().join(&nonce);
    std::fs::create_dir_all(&sbx_dir)?;
    let script_path = sbx_dir.join("entry.py");

    // Layer-2 application-level audit hook blocking ctypes/cffi/dlopen (and network/writes on non-Linux hosts)
    let net_block = if !policy.allow_net { "True" } else { "False" };
    let mut allowed_write_strs: Vec<String> = vec![sbx_dir.display().to_string()];
    for p in &policy.allow_write {
        allowed_write_strs.push(p.display().to_string());
    }
    let audit_prelude = format!(
        r#"def _pys_install_sandbox_hook(_block_net, _raw_writes):
    import sys as _sys, os as _os
    _realpath = _os.path.realpath
    _abspath = _os.path.abspath
    _sep = _os.sep
    _fspath = _os.fspath
    _fsdecode = _os.fsdecode
    _str = str
    _int = int
    _isinstance = isinstance
    _any = any
    _tuple = tuple
    _TypeError = TypeError
    _PermissionError = PermissionError
    _allow_roots = _tuple(_realpath(_abspath(_r)) for _r in _raw_writes)
    _write_flags = (
        getattr(_os, "O_WRONLY", 1)
        | getattr(_os, "O_RDWR", 2)
        | getattr(_os, "O_CREAT", 64)
        | getattr(_os, "O_TRUNC", 512)
        | getattr(_os, "O_APPEND", 1024)
    )
    _blocked_events = _tuple((
        "ctypes.dlopen", "ctypes.dlsym", "ctypes.set_errno", "ctypes.call_function",
        "os.system", "os.popen", "os.posix_spawn", "os.exec", "os.fork", "os.forkpty",
        "os.kill", "os.killpg", "fcntl.ioctl", "pty.fork",
        "subprocess.Popen", "winreg.CreateKey", "winreg.SaveKey",
        "winreg.SetValue", "winreg.DeleteKey", "winreg.DeleteValue",
    ))
    _blocked_imports = _tuple(("ctypes", "_ctypes", "cffi", "_winapi"))
    _net_events = _tuple((
        "socket.__new__", "socket.connect", "socket.bind", "socket.sendto",
        "socket.sendmsg", "socket.getaddrinfo", "socket.getnameinfo",
        "socket.gethostbyname", "socket.gethostbyaddr", "socket.gethostbyname_ex",
        "urllib.Request", "http.client.connect", "ftplib.connect", "smtplib.connect",
        "poplib.connect", "imaplib.open", "telnetlib.open", "nntplib.connect",
    ))
    _fs_write_one = _tuple((
        "os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.truncate", "shutil.rmtree",
    ))
    _fs_write_two = _tuple((
        "os.rename", "os.replace", "os.symlink", "os.link", "shutil.copyfile", "shutil.move",
    ))
    def _is_write_allowed(_raw):
        try:
            _p = _fsdecode(_fspath(_raw))
        except (_TypeError, ValueError):
            return False
        _rp = _realpath(_abspath(_p))
        for _root in _allow_roots:
            if _rp == _root or _rp.startswith(_root + _sep):
                return True
        return False
    def _audit(event, args):
        if event in _blocked_events:
            raise _PermissionError(f"E011 CapabilityViolation: blocked by sabik sandbox ({{event}})")
        if event == "import" and args and _str(args[0]).split(".")[0] in _blocked_imports:
            raise _PermissionError(f"E011 CapabilityViolation: blocked FFI import '{{args[0]}}' in sandbox")
        if _block_net and event in _net_events:
            raise _PermissionError(f"E011 CapabilityViolation: blocked network operation ({{event}}) in sandbox")
        if event == "open" and len(args) >= 2:
            _mode = args[1]
            _flags = args[2] if len(args) >= 3 else 0
            _is_w = (
                (_isinstance(_mode, _str) and _any(_c in _mode for _c in ("w", "a", "x", "+")))
                or (_isinstance(_flags, _int) and (_flags & _write_flags) != 0)
            )
            if _is_w and not _is_write_allowed(args[0]):
                raise _PermissionError(f"E011 CapabilityViolation: blocked file write outside allowlist ({{args[0]}})")
        elif event in _fs_write_one and args:
            if not _is_write_allowed(args[0]):
                raise _PermissionError(f"E011 CapabilityViolation: blocked filesystem mutation ({{event}})")
        elif event in _fs_write_two and args:
            if not _is_write_allowed(args[0]) or (len(args) >= 2 and not _is_write_allowed(args[1])):
                raise _PermissionError(f"E011 CapabilityViolation: blocked filesystem mutation ({{event}})")
    _sys.addaudithook(_audit)
_pys_install_sandbox_hook({net_block}, {allowed_writes:?})
del _pys_install_sandbox_hook
"#,
        net_block = net_block,
        allowed_writes = allowed_write_strs,
    );
    let body_without_future = transformed
        .python_source
        .strip_prefix("from __future__ import annotations\n")
        .unwrap_or(&transformed.python_source);
    let full_script = format!(
        "from __future__ import annotations\n{}{}",
        audit_prelude, body_without_future
    );
    std::fs::write(&script_path, &full_script)?;

    #[cfg(unix)]
    let py_bin_resolved = resolve_executable_path(&python_bin);
    #[cfg(target_os = "linux")]
    let (extra_rx, extra_ro, py_ld_lib_dir) = {
        let mut rx = Vec::new();
        let mut ro = Vec::new();
        let mut ld_dir: Option<PathBuf> = None;
        if let Some(prefix) = py_bin_resolved.parent().and_then(|p| p.parent()) {
            if prefix != Path::new("/usr") && prefix != Path::new("/") {
                let lib_d = prefix.join("lib");
                if lib_d.exists() {
                    ld_dir = Some(lib_d.clone());
                    rx.push(lib_d);
                }
                let lib64_d = prefix.join("lib64");
                if lib64_d.exists() {
                    rx.push(lib64_d);
                }
                for sub in ["bin", "share"] {
                    let sd = prefix.join(sub);
                    if sd.exists() {
                        ro.push(sd);
                    }
                }
            }
        }
        // Also allow unresolved venv prefix if running inside `.venv`/`venv`
        if let Some(venv_prefix) = python_bin.parent().and_then(|p| p.parent()) {
            if venv_prefix.is_dir()
                && venv_prefix != Path::new("/usr")
                && venv_prefix != Path::new("/")
            {
                ro.push(venv_prefix.to_path_buf());
            }
        }
        (rx, ro, ld_dir)
    };
    #[cfg(target_os = "linux")]
    let mut cmd = Command::new(&py_bin_resolved);
    #[cfg(target_os = "macos")]
    let mut cmd = build_macos_sandbox_cmd(&python_bin, &py_bin_resolved, &sbx_dir, policy);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut cmd = Command::new(&python_bin);
    cmd.arg("-I") // Isolated mode: ignores user site-packages and PYTHONPATH env
        .arg(&script_path)
        .args(args);

    // Scrub ALL host environment variables (prevents stealing OPENAI_API_KEY / AWS keys!)
    cmd.env_clear();
    cmd.env("LANG", "C.UTF-8");
    cmd.env("PYTHONUTF8", "1");
    #[cfg(target_os = "linux")]
    if let Some(ref ld_d) = py_ld_lib_dir {
        cmd.env("LD_LIBRARY_PATH", ld_d);
    }
    for key in &policy.allow_env {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    // Install kernel-level Landlock + Seccomp-BPF + rlimit ONLY in the forked child before exec!
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let policy_clone = policy.clone();
        let sbx_dir_clone = sbx_dir.clone();
        let py_exec_clone = py_bin_resolved.clone();
        unsafe {
            cmd.pre_exec(move || {
                apply_linux_child_sandbox(
                    &policy_clone,
                    &sbx_dir_clone,
                    &py_exec_clone,
                    &extra_rx,
                    &extra_ro,
                )
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::process::CommandExt;
        let max_cpu_s = ((policy.max_time_ms.max(1000) + 999) / 1000) as libc::rlim_t;
        unsafe {
            cmd.pre_exec(move || apply_macos_child_rlimits(max_cpu_s));
        }
    }

    #[cfg(windows)]
    let (output, timed_out, oom_killed) = {
        if let Some(res) =
            win_appcontainer::run_in_appcontainer(&python_bin, &script_path, args, &sbx_dir, policy)
        {
            (res.0, res.1, false)
        } else {
            let (out, to) = run_windows_job_fallback(&mut cmd, &python_bin, policy)?;
            (out, to, false)
        }
    };
    #[cfg(target_os = "macos")]
    let (output, timed_out, oom_killed) = run_macos_watched(&mut cmd, &python_bin, policy)?;
    #[cfg(not(any(windows, target_os = "macos")))]
    let (output, timed_out, oom_killed) = (
        cmd.output()
            .with_context(|| format!("Failed to launch sandboxed '{}'", python_bin.display()))?,
        false,
        false,
    );

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let raw_stderr = if timed_out {
        format!(
            "TimeoutError: sandboxed process exceeded max_time_ms ({} ms)\n",
            policy.max_time_ms
        )
    } else if oom_killed {
        format!(
            "MemoryError: sandboxed process exceeded max_mem_mb ({} MB)\n",
            policy.max_mem_mb
        )
    } else {
        String::from_utf8_lossy(&output.stderr).to_string()
    };
    let stderr = remap_traceback(
        &raw_stderr,
        &script_path.display().to_string(),
        &file.display().to_string(),
        &transformed.source_map,
    );
    let _ = std::fs::remove_dir_all(&sbx_dir);

    #[cfg(unix)]
    let exit_code = if timed_out {
        124
    } else if oom_killed {
        137
    } else {
        use std::os::unix::process::ExitStatusExt;
        output
            .status
            .code()
            .unwrap_or_else(|| output.status.signal().map(|s| 128 + s).unwrap_or(1))
    };
    #[cfg(not(unix))]
    let exit_code = if timed_out {
        124
    } else if oom_killed {
        137
    } else {
        output.status.code().unwrap_or(1)
    };

    Ok(ExecOutput {
        exit_code,
        stdout,
        stderr,
    })
}

#[cfg(unix)]
fn resolve_executable_path(bin: &Path) -> PathBuf {
    if bin.is_absolute() {
        return std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            let cand = Path::new(dir).join(bin);
            if cand.is_file() {
                return std::fs::canonicalize(&cand).unwrap_or(cand);
            }
        }
    }
    PathBuf::from("/usr/bin/python3")
}

#[cfg(target_os = "linux")]
fn apply_linux_child_sandbox(
    policy: &SandboxPolicy,
    sbx_dir: &Path,
    python_exec: &Path,
    extra_rx: &[PathBuf],
    extra_ro: &[PathBuf],
) -> std::io::Result<()> {
    use landlock::{
        Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        ABI,
    };

    // 1. POSIX rlimit: CPU time, file-write size, and virtual memory caps
    // (Note: `RLIMIT_NOFILE` is applied AFTER Landlock opens its `PathFd` handles!)
    let cpu_secs = policy.max_time_ms.div_ceil(1000).max(1);
    let cpu_lim = libc::rlimit {
        rlim_cur: cpu_secs,
        rlim_max: cpu_secs + 1,
    };
    let fsize_lim = libc::rlimit {
        rlim_cur: 64 * 1024 * 1024,
        rlim_max: 64 * 1024 * 1024,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim);
        libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_lim);
        if policy.max_mem_mb > 0 {
            let mem_bytes = policy.max_mem_mb.saturating_mul(1024 * 1024);
            let mem_lim = libc::rlimit {
                rlim_cur: mem_bytes,
                rlim_max: mem_bytes,
            };
            libc::setrlimit(libc::RLIMIT_AS, &mem_lim);
        }
    }

    // 2. Linux Kernel Landlock LSM (FS + TCP)
    let abi = ABI::V5;
    let mut ruleset_builder = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if !policy.allow_net {
        ruleset_builder = ruleset_builder
            .handle_access(AccessNet::from_all(abi))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }

    let mut ruleset = ruleset_builder
        .create()
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    // Minimal read-only runtime paths required for CPython dynamic linking & stdlib
    let ro_access = AccessFs::ReadFile | AccessFs::ReadDir;
    let rx_access = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;

    // Allow executing ONLY the Python interpreter binary and shared libraries
    let py_fd = PathFd::new(python_exec).map_err(|e| std::io::Error::other(e.to_string()))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(py_fd, rx_access))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    for exec_path in [
        Path::new("/lib"),
        Path::new("/lib64"),
        Path::new("/usr/lib"),
    ] {
        if exec_path.exists() {
            let fd = PathFd::new(exec_path).map_err(|e| std::io::Error::other(e.to_string()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, rx_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }
    for exec_path in extra_rx {
        if exec_path.exists() {
            let fd = PathFd::new(exec_path).map_err(|e| std::io::Error::other(e.to_string()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, rx_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }
    let sbx_fd = PathFd::new(sbx_dir).map_err(|e| std::io::Error::other(e.to_string()))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(sbx_fd, ro_access))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    for ro_path in [
        Path::new("/usr/bin"),
        Path::new("/usr/share"),
        Path::new("/etc/ld.so.cache"),
        Path::new("/etc/alternatives"),
        Path::new("/dev/null"),
        Path::new("/dev/urandom"),
    ] {
        if ro_path.exists() {
            let fd = PathFd::new(ro_path).map_err(|e| std::io::Error::other(e.to_string()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }
    for ro_path in extra_ro {
        if ro_path.exists() {
            let fd = PathFd::new(ro_path).map_err(|e| std::io::Error::other(e.to_string()))?;
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }
    for p in &policy.allow_read {
        if let Ok(fd) = PathFd::new(p) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }
    let rw_access = AccessFs::from_all(abi) & !AccessFs::Execute;
    for p in &policy.allow_write {
        if let Ok(fd) = PathFd::new(p) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, rw_access))
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
    }

    ruleset
        .restrict_self()
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    // 3. Unprivileged Linux Seccomp-BPF:
    //    - Rejects foreign architectures and x86_64 x32-ABI syscalls (>= 0x40000000)
    //    - Always blocks `SYS_ptrace` and `SYS_io_uring_setup`
    //    - When `!policy.allow_net`, blocks `SYS_socket` & `SYS_socketpair` (TCP, UDP, UNIX sockets)
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    install_seccomp_policy(policy.allow_net)?;

    // 4. Cap open file descriptors after Landlock PathFd setup so inherited O_CLOEXEC FDs
    //    from parent multi-threaded processes never cause spurious EMFILE during sandbox setup.
    let nofile_lim = libc::rlimit {
        rlim_cur: 128,
        rlim_max: 128,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_lim);
    }

    Ok(())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn install_seccomp_policy(allow_net: bool) -> std::io::Result<()> {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;

    #[cfg(target_arch = "x86_64")]
    const SYS_SOCKET: u32 = 41;
    #[cfg(target_arch = "aarch64")]
    const SYS_SOCKET: u32 = 198;

    #[cfg(target_arch = "x86_64")]
    const SYS_SOCKETPAIR: u32 = 53;
    #[cfg(target_arch = "aarch64")]
    const SYS_SOCKETPAIR: u32 = 199;

    #[cfg(target_arch = "x86_64")]
    const SYS_PTRACE: u32 = 101;
    #[cfg(target_arch = "aarch64")]
    const SYS_PTRACE: u32 = 117;

    const SYS_IO_URING_SETUP: u32 = 425;
    #[cfg(target_arch = "x86_64")]
    const SYS_MEMFD_CREATE: u32 = 319;
    #[cfg(target_arch = "aarch64")]
    const SYS_MEMFD_CREATE: u32 = 279;
    #[cfg(target_arch = "x86_64")]
    const SYS_EXECVEAT: u32 = 322;
    #[cfg(target_arch = "aarch64")]
    const SYS_EXECVEAT: u32 = 281;
    #[cfg(target_arch = "x86_64")]
    const SYS_PROCESS_VM_READV: u32 = 310;
    #[cfg(target_arch = "aarch64")]
    const SYS_PROCESS_VM_READV: u32 = 270;
    #[cfg(target_arch = "x86_64")]
    const SYS_PROCESS_VM_WRITEV: u32 = 311;
    #[cfg(target_arch = "aarch64")]
    const SYS_PROCESS_VM_WRITEV: u32 = 271;
    #[cfg(target_arch = "x86_64")]
    const SYS_USERFAULTFD: u32 = 323;
    #[cfg(target_arch = "aarch64")]
    const SYS_USERFAULTFD: u32 = 282;
    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: u32 = 321;
    #[cfg(target_arch = "aarch64")]
    const SYS_BPF: u32 = 280;
    #[cfg(target_arch = "x86_64")]
    const SYS_UNSHARE: u32 = 272;
    #[cfg(target_arch = "aarch64")]
    const SYS_UNSHARE: u32 = 97;
    #[cfg(target_arch = "x86_64")]
    const SYS_MOUNT: u32 = 165;
    #[cfg(target_arch = "aarch64")]
    const SYS_MOUNT: u32 = 40;

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const EPERM: u32 = 1;

    let mut denied: Vec<u32> = vec![
        SYS_PTRACE,
        SYS_IO_URING_SETUP,
        SYS_MEMFD_CREATE,
        SYS_EXECVEAT,
        SYS_PROCESS_VM_READV,
        SYS_PROCESS_VM_WRITEV,
        SYS_USERFAULTFD,
        SYS_BPF,
        SYS_UNSHARE,
        SYS_MOUNT,
    ];
    if !allow_net {
        denied.push(SYS_SOCKET);
        denied.push(SYS_SOCKETPAIR);
    }

    let mut filter = vec![
        // Load arch (offset 4 in seccomp_data)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
        // Load syscall nr (offset 0 in seccomp_data)
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];

    // Block x32 ABI syscalls (>= 0x40000000) on x86_64
    #[cfg(target_arch = "x86_64")]
    {
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        filter.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });
    }

    let n = denied.len();
    for (idx, &nr) in denied.iter().enumerate() {
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (n - idx) as u8,
            jf: 0,
            k: nr,
        });
    }
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    });

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn escape_seatbelt_str(p: &Path) -> String {
    let raw = p.display().to_string();
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

#[cfg(target_os = "macos")]
fn push_unique_path(list: &mut Vec<PathBuf>, p: PathBuf) {
    if !list.contains(&p) {
        list.push(p);
    }
}

#[cfg(target_os = "macos")]
fn push_ancestors(list: &mut Vec<PathBuf>, p: &Path) {
    if !p.is_absolute() {
        return;
    }
    let mut cur = p.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            break;
        }
        push_unique_path(list, dir.to_path_buf());
        cur = dir.parent();
    }
}

#[cfg(target_os = "macos")]
fn resolve_non_canon_exe(bin: &Path) -> Option<PathBuf> {
    if bin.is_absolute() {
        return Some(bin.to_path_buf());
    }
    let path_env = std::env::var("PATH").ok()?;
    for dir in path_env.split(':') {
        let cand = Path::new(dir).join(bin);
        if cand.is_absolute() && cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn build_macos_sandbox_cmd(
    python_bin: &Path,
    py_bin_resolved: &Path,
    sbx_dir: &Path,
    policy: &SandboxPolicy,
) -> Command {
    let profile_path = sbx_dir.join("policy.sb");
    let mut sb = String::from(
        "(version 1)\n\
(allow default)\n\
(deny file-write*)\n\
(deny process-exec)\n\
(deny file-read* (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/var/root\"))\n\
(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\"))\n",
    );
    if !policy.allow_net {
        sb.push_str("(deny network*)\n");
    }

    // Restrict `process-exec` strictly to absolute Python paths & prefixes (Seatbelt rejects relative paths!).
    let mut py_execs = Vec::new();
    if let Some(nc) = resolve_non_canon_exe(python_bin) {
        if nc.is_absolute() {
            push_unique_path(&mut py_execs, nc);
        }
    }
    if py_bin_resolved.is_absolute() {
        push_unique_path(&mut py_execs, py_bin_resolved.to_path_buf());
    }
    let mut py_prefixes = Vec::new();
    for b in &py_execs {
        if let Some(prefix) = b.parent().and_then(|p| p.parent()) {
            if prefix.is_absolute() && prefix != Path::new("/") && prefix != Path::new("/usr") {
                push_unique_path(&mut py_prefixes, prefix.to_path_buf());
            }
        }
    }

    // Read/write allowlists (both raw and canonicalized absolute paths to handle /var -> /private/var symlinks)
    let mut rw_dirs = Vec::new();
    if sbx_dir.is_absolute() {
        push_unique_path(&mut rw_dirs, sbx_dir.to_path_buf());
    }
    if let Ok(canon) = std::fs::canonicalize(sbx_dir) {
        if canon.is_absolute() {
            push_unique_path(&mut rw_dirs, canon);
        }
    }
    for p in &policy.allow_write {
        if p.is_absolute() {
            push_unique_path(&mut rw_dirs, p.clone());
        }
        if let Ok(canon) = std::fs::canonicalize(p) {
            if canon.is_absolute() {
                push_unique_path(&mut rw_dirs, canon);
            }
        }
    }
    let mut ro_dirs = Vec::new();
    for p in &policy.allow_read {
        if p.is_absolute() {
            push_unique_path(&mut ro_dirs, p.clone());
        }
        if let Ok(canon) = std::fs::canonicalize(p) {
            if canon.is_absolute() {
                push_unique_path(&mut ro_dirs, canon);
            }
        }
    }

    // Allow stat/traverse metadata on ancestor directories ONLY (does NOT allow reading $HOME contents).
    let mut meta_ancestors = Vec::new();
    for p in py_execs
        .iter()
        .chain(py_prefixes.iter())
        .chain(rw_dirs.iter())
        .chain(ro_dirs.iter())
    {
        push_ancestors(&mut meta_ancestors, p);
    }
    if !meta_ancestors.is_empty() {
        sb.push_str("(allow file-read-metadata");
        for a in &meta_ancestors {
            sb.push_str(&format!(" (literal {})", escape_seatbelt_str(a)));
        }
        sb.push_str(")\n");
    }

    if !py_execs.is_empty() || !py_prefixes.is_empty() {
        sb.push_str("(allow process-exec");
        for b in &py_execs {
            sb.push_str(&format!(" (literal {})", escape_seatbelt_str(b)));
        }
        for pf in &py_prefixes {
            sb.push_str(&format!(" (subpath {})", escape_seatbelt_str(pf)));
        }
        sb.push_str(")\n");
    }

    for pf in &py_prefixes {
        sb.push_str(&format!(
            "(allow file-read* (subpath {}))\n",
            escape_seatbelt_str(pf)
        ));
    }

    for p in &rw_dirs {
        let esc = escape_seatbelt_str(p);
        sb.push_str(&format!("(allow file-read* file-write* (subpath {esc}))\n"));
    }

    for p in &ro_dirs {
        sb.push_str(&format!(
            "(allow file-read* (subpath {}))\n",
            escape_seatbelt_str(p)
        ));
    }

    let _ = std::fs::write(&profile_path, sb);
    if Path::new("/usr/bin/sandbox-exec").is_file() {
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-f")
            .arg(&profile_path)
            .arg("--")
            .arg(py_bin_resolved);
        c
    } else {
        Command::new(py_bin_resolved)
    }
}

#[cfg(target_os = "macos")]
fn apply_macos_child_rlimits(max_cpu_s: libc::rlim_t) -> std::io::Result<()> {
    unsafe {
        let cpu = libc::rlimit {
            rlim_cur: max_cpu_s,
            rlim_max: max_cpu_s.saturating_add(1),
        };
        if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fsize = libc::rlimit {
            rlim_cur: 64 * 1024 * 1024,
            rlim_max: 64 * 1024 * 1024,
        };
        if libc::setrlimit(libc::RLIMIT_FSIZE, &fsize) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let nofile = libc::rlimit {
            rlim_cur: 256,
            rlim_max: 256,
        };
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_child_memory_bytes(pid: u32) -> Option<u64> {
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V2,
            (&mut info as *mut libc::rusage_info_v2).cast::<libc::rusage_info_t>(),
        )
    };
    if rc == 0 {
        Some(info.ri_phys_footprint.max(info.ri_resident_size))
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn run_macos_watched(
    cmd: &mut Command,
    python_bin: &Path,
    policy: &SandboxPolicy,
) -> Result<(std::process::Output, bool, bool)> {
    use std::io::Read;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to launch sandboxed '{}'", python_bin.display()))?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(policy.max_time_ms.max(100));
    let max_mem_bytes = policy.max_mem_mb.saturating_mul(1024 * 1024);
    let mut timed_out = false;
    let mut oom_killed = false;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if std::time::Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
            None if max_mem_bytes > 0
                && macos_child_memory_bytes(child_pid).is_some_and(|b| b > max_mem_bytes) =>
            {
                oom_killed = true;
                let _ = child.kill();
                break child.wait()?;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    };
    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok((
        std::process::Output {
            status,
            stdout,
            stderr,
        },
        timed_out,
        oom_killed,
    ))
}

#[cfg(windows)]
fn run_windows_job_fallback(
    cmd: &mut Command,
    python_bin: &Path,
    policy: &SandboxPolicy,
) -> Result<(std::process::Output, bool)> {
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to launch sandboxed '{}'", python_bin.display()))?;
    let job = win_job::WinJobGuard::attach(
        child.as_raw_handle() as *mut std::ffi::c_void,
        policy.max_mem_mb,
    );
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(policy.max_time_ms.max(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if std::time::Instant::now() >= deadline => {
                timed_out = true;
                if let Some(ref j) = job {
                    j.terminate(124);
                } else {
                    let _ = child.kill();
                }
                break child.wait()?;
            }
            None => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    };
    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    Ok((
        std::process::Output {
            status,
            stdout,
            stderr,
        },
        timed_out,
    ))
}

/// Full-strength Windows Job Object containment (process + job RAM cap, fork-bomb cap, UI isolation, kill-on-close).
#[cfg(windows)]
#[allow(dead_code)]
mod win_job {
    use std::ffi::c_void;

    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: i32 = 4;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_UILIMIT_ALL: u32 = 0x0000_00FF;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    struct BasicUiRestrictions {
        ui_restrictions_class: u32,
    }

    extern "system" {
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// RAII owner of a Windows Job Object handle; closing it kills any still-running assigned process tree.
    pub struct WinJobGuard(*mut c_void);

    impl WinJobGuard {
        /// Create a hardened Job Object and assign `process` to it.
        /// Returns `None` (without failing the run) if the host forbids job creation or nesting.
        pub fn attach(process: *mut c_void, max_mem_mb: u64) -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let guard = WinJobGuard(job);
                let mem_bytes = (max_mem_mb as usize).saturating_mul(1024 * 1024);
                let mut info: ExtendedLimitInformation = std::mem::zeroed();
                info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.basic.active_process_limit = 4;
                info.process_memory_limit = mem_bytes;
                info.job_memory_limit = mem_bytes;
                if SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &mut info as *mut ExtendedLimitInformation as *mut c_void,
                    std::mem::size_of::<ExtendedLimitInformation>() as u32,
                ) == 0
                {
                    return None;
                }
                let mut ui = BasicUiRestrictions {
                    ui_restrictions_class: JOB_OBJECT_UILIMIT_ALL,
                };
                let _ = SetInformationJobObject(
                    job,
                    JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
                    &mut ui as *mut BasicUiRestrictions as *mut c_void,
                    std::mem::size_of::<BasicUiRestrictions>() as u32,
                );
                if AssignProcessToJobObject(job, process) == 0 {
                    return None;
                }
                Some(guard)
            }
        }

        pub fn terminate(&self, exit_code: u32) {
            unsafe {
                let _ = TerminateJobObject(self.0, exit_code);
            }
        }
    }

    impl Drop for WinJobGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Kernel-level Windows AppContainer isolation (zero extra dependencies, dynamic `userenv.dll` loading,
/// graceful fallback to `run_windows_job_fallback` when the host Python dir lacks AppContainer ACLs).
#[cfg(windows)]
mod win_appcontainer {
    use super::{win_job, SandboxPolicy, SBX_NONCE};
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    const WAIT_OBJECT_0: u32 = 0;
    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SET_ACCESS: u32 = 2;
    const REVOKE_ACCESS: u32 = 4;
    const SUB_CONTAINERS_AND_OBJECTS_INHERIT: u32 = 0x3;
    const TRUSTEE_IS_SID: u32 = 0;
    const TRUSTEE_IS_UNKNOWN: u32 = 0;
    const FILE_GENERIC_RX: u32 = 0x0012_00A9;
    const FILE_GENERIC_RWX: u32 = 0x0013_01FF;
    const SE_GROUP_ENABLED: u32 = 0x0000_0004;
    const STATUS_DLL_INIT_FAILED: u32 = 0xC000_0142;
    const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
    const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct SecurityCapabilities {
        app_container_sid: *mut c_void,
        capabilities: *mut SidAndAttributes,
        capability_count: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[repr(C)]
    struct TrusteeW {
        p_multiple_trustee: *mut c_void,
        multiple_trustee_operation: u32,
        trustee_form: u32,
        trustee_type: u32,
        ptstr_name: *mut c_void,
    }

    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: u32,
        grf_inheritance: u32,
        trustee: TrusteeW,
    }

    type CreateProfileFn = unsafe extern "system" fn(
        name: *const u16,
        display_name: *const u16,
        description: *const u16,
        capabilities: *const SidAndAttributes,
        capability_count: u32,
        pp_sid: *mut *mut c_void,
    ) -> i32;
    type DeleteProfileFn = unsafe extern "system" fn(name: *const u16) -> i32;

    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn SearchPathW(
            path: *const u16,
            file_name: *const u16,
            ext: *const u16,
            buf_len: u32,
            buf: *mut u16,
            file_part: *mut *mut u16,
        ) -> u32;
        fn CreatePipe(
            h_read: *mut *mut c_void,
            h_write: *mut *mut c_void,
            attrs: *const SecurityAttributes,
            size: u32,
        ) -> i32;
        fn SetHandleInformation(h: *mut c_void, mask: u32, flags: u32) -> i32;
        fn InitializeProcThreadAttributeList(
            list: *mut c_void,
            count: u32,
            flags: u32,
            size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            list: *mut c_void,
            flags: u32,
            attribute: usize,
            value: *mut c_void,
            size: usize,
            prev: *mut c_void,
            ret_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(list: *mut c_void);
        fn CreateProcessW(
            app_name: *const u16,
            cmd_line: *mut u16,
            proc_attrs: *const SecurityAttributes,
            thread_attrs: *const SecurityAttributes,
            inherit_handles: i32,
            creation_flags: u32,
            env: *mut c_void,
            cur_dir: *const u16,
            startup_info: *mut StartupInfoW,
            proc_info: *mut ProcessInformation,
        ) -> i32;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(ptr: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn FreeSid(sid: *mut c_void) -> *mut c_void;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: i32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
        fn SetEntriesInAclW(
            count: u32,
            entries: *const ExplicitAccessW,
            old_acl: *mut c_void,
            new_acl: *mut *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: i32,
            security_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut bs = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                bs += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(bs * 2 + 1));
                out.push('"');
                bs = 0;
            } else {
                out.push_str(&"\\".repeat(bs));
                bs = 0;
                out.push(ch);
            }
        }
        out.push_str(&"\\".repeat(bs * 2));
        out.push('"');
        out
    }

    fn resolve_exe(bin: &Path) -> Option<PathBuf> {
        if bin.is_absolute() && bin.is_file() {
            return Some(bin.to_path_buf());
        }
        let name = to_wide(bin.as_os_str());
        let ext = to_wide(OsStr::new(".exe"));
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            SearchPathW(
                std::ptr::null(),
                name.as_ptr(),
                ext.as_ptr(),
                buf.len() as u32,
                buf.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
        use std::os::windows::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_wide(
            &buf[..len as usize],
        )))
    }

    fn set_dir_acl(path: &Path, sid: *mut c_void, access: u32, mode: u32) -> bool {
        let wpath = to_wide(path.as_os_str());
        unsafe {
            let mut old_dacl: *mut c_void = std::ptr::null_mut();
            let mut sd: *mut c_void = std::ptr::null_mut();
            if GetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut old_dacl,
                std::ptr::null_mut(),
                &mut sd,
            ) != 0
            {
                return false;
            }
            let ea = ExplicitAccessW {
                grf_access_permissions: access,
                grf_access_mode: mode,
                grf_inheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                trustee: TrusteeW {
                    p_multiple_trustee: std::ptr::null_mut(),
                    multiple_trustee_operation: 0,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_UNKNOWN,
                    ptstr_name: sid,
                },
            };
            let mut new_dacl: *mut c_void = std::ptr::null_mut();
            let ok = SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) == 0
                && SetNamedSecurityInfoW(
                    wpath.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    new_dacl,
                    std::ptr::null_mut(),
                ) == 0;
            if !new_dacl.is_null() {
                LocalFree(new_dacl);
            }
            if !sd.is_null() {
                LocalFree(sd);
            }
            ok
        }
    }

    struct AppContainerGuard {
        userenv: *mut c_void,
        delete_fn: DeleteProfileFn,
        name_w: Vec<u16>,
        sid: *mut c_void,
        net_sid: *mut c_void,
        granted_paths: Vec<PathBuf>,
    }

    impl Drop for AppContainerGuard {
        fn drop(&mut self) {
            for p in &self.granted_paths {
                let _ = set_dir_acl(p, self.sid, 0, REVOKE_ACCESS);
            }
            unsafe {
                if !self.net_sid.is_null() {
                    LocalFree(self.net_sid);
                }
                if !self.sid.is_null() {
                    FreeSid(self.sid);
                }
                let _ = (self.delete_fn)(self.name_w.as_ptr());
                if !self.userenv.is_null() {
                    FreeLibrary(self.userenv);
                }
            }
        }
    }

    /// Execute Python inside a Windows AppContainer + Full Job Object.
    /// Returns `None` if AppContainer is unavailable or the host Python install lacks read ACLs.
    pub fn run_in_appcontainer(
        python_bin: &Path,
        script_path: &Path,
        args: &[String],
        sbx_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Option<(std::process::Output, bool)> {
        let exe_path = resolve_exe(python_bin)?;
        let dll_w = to_wide(OsStr::new("userenv.dll"));
        let userenv = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if userenv.is_null() {
            return None;
        }
        let create_ptr =
            unsafe { GetProcAddress(userenv, b"CreateAppContainerProfile\0".as_ptr()) };
        let delete_ptr =
            unsafe { GetProcAddress(userenv, b"DeleteAppContainerProfile\0".as_ptr()) };
        if create_ptr.is_null() || delete_ptr.is_null() {
            unsafe { FreeLibrary(userenv) };
            return None;
        }
        let create_fn: CreateProfileFn = unsafe { std::mem::transmute(create_ptr) };
        let delete_fn: DeleteProfileFn = unsafe { std::mem::transmute(delete_ptr) };

        let seq = SBX_NONCE.fetch_add(1, Ordering::Relaxed);
        let name = format!("Sabik.Sbx.{}.{}", std::process::id(), seq);
        let name_w = to_wide(OsStr::new(&name));
        let mut sid: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            create_fn(
                name_w.as_ptr(),
                name_w.as_ptr(),
                name_w.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr != 0 || sid.is_null() {
            unsafe { FreeLibrary(userenv) };
            return None;
        }
        let mut guard = AppContainerGuard {
            userenv,
            delete_fn,
            name_w,
            sid,
            net_sid: std::ptr::null_mut(),
            granted_paths: Vec::new(),
        };

        // Kernel network capability (`S-1-15-3-1` = internetClient) ONLY when `--allow-net` is given.
        let mut net_cap = SidAndAttributes {
            sid: std::ptr::null_mut(),
            attributes: SE_GROUP_ENABLED,
        };
        let (caps_ptr, caps_count) = if policy.allow_net {
            let sid_str = to_wide(OsStr::new("S-1-15-3-1"));
            let mut nsid: *mut c_void = std::ptr::null_mut();
            if unsafe { ConvertStringSidToSidW(sid_str.as_ptr(), &mut nsid) } != 0
                && !nsid.is_null()
            {
                guard.net_sid = nsid;
                net_cap.sid = nsid;
                (&mut net_cap as *mut SidAndAttributes, 1u32)
            } else {
                (std::ptr::null_mut(), 0u32)
            }
        } else {
            (std::ptr::null_mut(), 0u32)
        };

        // Grant minimal NTFS ACLs to the ephemeral AppContainer SID (revoked in `Drop`).
        if set_dir_acl(sbx_dir, guard.sid, FILE_GENERIC_RWX, SET_ACCESS) {
            guard.granted_paths.push(sbx_dir.to_path_buf());
        }
        for p in &policy.allow_write {
            if p.exists() && set_dir_acl(p, guard.sid, FILE_GENERIC_RWX, SET_ACCESS) {
                guard.granted_paths.push(p.clone());
            }
        }
        for p in &policy.allow_read {
            if p.exists() && set_dir_acl(p, guard.sid, FILE_GENERIC_RX, SET_ACCESS) {
                guard.granted_paths.push(p.clone());
            }
        }
        if let Some(py_dir) = exe_path.parent() {
            if set_dir_acl(py_dir, guard.sid, FILE_GENERIC_RX, SET_ACCESS) {
                guard.granted_paths.push(py_dir.to_path_buf());
            }
        }

        // Scrubbed UTF-16LE environment block (keeps only minimal Windows runtime vars + `--allow-env`).
        let mut env_pairs: Vec<(String, String)> = vec![
            ("LANG".to_string(), "C.UTF-8".to_string()),
            ("PYTHONUTF8".to_string(), "1".to_string()),
        ];
        if let Ok(sr) = std::env::var("SystemRoot") {
            env_pairs.push(("SystemRoot".to_string(), sr));
        }
        for key in &policy.allow_env {
            if let Ok(val) = std::env::var(key) {
                env_pairs.push((key.clone(), val));
            }
        }
        let mut env_block: Vec<u16> = Vec::new();
        for (k, v) in env_pairs {
            let entry = format!("{k}={v}");
            env_block.extend(entry.encode_utf16());
            env_block.push(0);
        }
        env_block.push(0);

        // Create inheritable stdout & stderr pipes.
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let (mut out_r, mut out_w): (*mut c_void, *mut c_void) =
            (std::ptr::null_mut(), std::ptr::null_mut());
        let (mut err_r, mut err_w): (*mut c_void, *mut c_void) =
            (std::ptr::null_mut(), std::ptr::null_mut());
        unsafe {
            if CreatePipe(&mut out_r, &mut out_w, &sa, 0) == 0 {
                return None;
            }
            if CreatePipe(&mut err_r, &mut err_w, &sa, 0) == 0 {
                CloseHandle(out_r);
                CloseHandle(out_w);
                return None;
            }
            SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
        }

        // Build `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`.
        let mut attr_size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
        }
        if attr_size == 0 {
            unsafe {
                CloseHandle(out_r);
                CloseHandle(out_w);
                CloseHandle(err_r);
                CloseHandle(err_w);
            }
            return None;
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_list = attr_buf.as_mut_ptr() as *mut c_void;
        let mut sec_caps = SecurityCapabilities {
            app_container_sid: guard.sid,
            capabilities: caps_ptr,
            capability_count: caps_count,
            reserved: 0,
        };
        let init_ok = unsafe {
            InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) != 0
                && UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    &mut sec_caps as *mut SecurityCapabilities as *mut c_void,
                    std::mem::size_of::<SecurityCapabilities>(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) != 0
        };
        if !init_ok {
            unsafe {
                DeleteProcThreadAttributeList(attr_list);
                CloseHandle(out_r);
                CloseHandle(out_w);
                CloseHandle(err_r);
                CloseHandle(err_w);
            }
            return None;
        }

        let mut cmd_str = format!(
            "{} -I {}",
            quote_win_arg(&exe_path.display().to_string()),
            quote_win_arg(&script_path.display().to_string())
        );
        for a in args {
            cmd_str.push(' ');
            cmd_str.push_str(&quote_win_arg(a));
        }
        let mut cmd_w: Vec<u16> = cmd_str.encode_utf16().chain(std::iter::once(0)).collect();
        let app_w = to_wide(exe_path.as_os_str());
        let cwd_w = to_wide(sbx_dir.as_os_str());
        let mut si_ex: StartupInfoExW = unsafe { std::mem::zeroed() };
        si_ex.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
        si_ex.startup_info.dw_flags = STARTF_USESTDHANDLES;
        si_ex.startup_info.h_std_input = INVALID_HANDLE_VALUE;
        si_ex.startup_info.h_std_output = out_w;
        si_ex.startup_info.h_std_error = err_w;
        si_ex.lp_attribute_list = attr_list;

        let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_NO_WINDOW
                    | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_mut_ptr() as *mut c_void,
                cwd_w.as_ptr(),
                &mut si_ex.startup_info,
                &mut pi,
            ) != 0
        };
        unsafe {
            DeleteProcThreadAttributeList(attr_list);
            CloseHandle(out_w);
            CloseHandle(err_w);
        }
        if !created {
            unsafe {
                CloseHandle(out_r);
                CloseHandle(err_r);
            }
            return None;
        }

        // Attach suspended child to Full Job Object BEFORE resuming (zero race window!).
        let job = win_job::WinJobGuard::attach(pi.h_process, policy.max_mem_mb);
        unsafe {
            ResumeThread(pi.h_thread);
            CloseHandle(pi.h_thread);
        }

        let mut out_file = unsafe { std::fs::File::from_raw_handle(out_r) };
        let mut err_file = unsafe { std::fs::File::from_raw_handle(err_r) };
        let t_out = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = out_file.read_to_end(&mut buf);
            buf
        });
        let t_err = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = err_file.read_to_end(&mut buf);
            buf
        });

        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(policy.max_time_ms.max(100));
        let mut timed_out = false;
        loop {
            let w = unsafe { WaitForSingleObject(pi.h_process, 10) };
            if w == WAIT_OBJECT_0 {
                break;
            }
            if std::time::Instant::now() >= deadline {
                timed_out = true;
                if let Some(ref j) = job {
                    j.terminate(124);
                }
                unsafe { WaitForSingleObject(pi.h_process, 500) };
                break;
            }
        }
        let mut exit_code: u32 = 1;
        unsafe {
            GetExitCodeProcess(pi.h_process, &mut exit_code);
            CloseHandle(pi.h_process);
        }
        drop(job);
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();

        // Fallback gracefully if host Python lacks `ALL APPLICATION PACKAGES` read ACLs.
        if !timed_out
            && stdout.is_empty()
            && matches!(
                exit_code,
                STATUS_DLL_INIT_FAILED | STATUS_ACCESS_DENIED | STATUS_DLL_NOT_FOUND
            )
        {
            return None;
        }
        Some((
            std::process::Output {
                status: std::process::ExitStatus::from_raw(exit_code),
                stdout,
                stderr,
            },
            timed_out,
        ))
    }
}
