use crate::project::config::discover_project;
use anyhow::{bail, Context, Result};
use std::path::Path;
use std::process::Command;

fn has_cmd(prog: &str) -> bool {
    Command::new(prog)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn validate_package_spec(spec: &str) -> Result<()> {
    if spec.trim().is_empty() {
        bail!("Invalid empty package specifier for `sabik add`");
    }
    if spec.starts_with('-') {
        bail!("Invalid package specifier '{spec}': option flags are not allowed");
    }
    if spec.contains(['\0', '\n', '\r']) {
        bail!("Invalid package specifier '{spec}': control characters are not allowed");
    }
    Ok(())
}

fn venv_python_path(venv_dir: &Path) -> std::path::PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    }
}

/// Install Python packages cleanly into standard `.venv` by delegating to `uv` when present
/// or `python3 -m pip` otherwise (100% compatible with C-extensions like NumPy/PyTorch/Pydantic).
pub fn add_packages(project_dir: &Path, packages: &[String]) -> Result<String> {
    if packages.is_empty() {
        bail!("No packages specified for `pys add`");
    }
    for pkg in packages {
        validate_package_spec(pkg)?;
    }
    let (root, _) = discover_project(project_dir);
    let venv_dir = root.join(".venv");
    let venv_py = venv_python_path(&venv_dir);

    if has_cmd("uv") {
        if !venv_dir.is_dir() {
            let st = Command::new("uv")
                .args(["venv", &venv_dir.display().to_string()])
                .status()
                .context("Failed to run `uv venv`")?;
            if !st.success() {
                bail!("`uv venv` failed");
            }
        }
        let out = Command::new("uv")
            .arg("pip")
            .arg("install")
            .arg("--python")
            .arg(&venv_py)
            .arg("--")
            .args(packages)
            .output()
            .context("Failed to run `uv pip install`")?;
        if !out.status.success() {
            bail!(
                "`uv pip install` failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        return Ok(format!(
            "installed via uv into {}: {}",
            venv_dir.display(),
            packages.join(", ")
        ));
    }

    let sys_py = if cfg!(windows) { "python" } else { "python3" };
    if !venv_dir.is_dir() {
        let st = Command::new(sys_py)
            .args(["-m", "venv", &venv_dir.display().to_string()])
            .status()
            .context("Failed to create `.venv` via `python -m venv`")?;
        if !st.success() {
            bail!("`{sys_py} -m venv` failed");
        }
    }
    let out = Command::new(&venv_py)
        .args(["-m", "pip", "install", "--"])
        .args(packages)
        .output()
        .context("Failed to run `pip install`")?;
    if !out.status.success() {
        bail!(
            "`pip install` failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(format!(
        "installed via pip into {}: {}",
        venv_dir.display(),
        packages.join(", ")
    ))
}
