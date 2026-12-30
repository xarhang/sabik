use std::fs;
use zed_extension_api::{self as zed, LanguageServerId, Result};

struct SabikExtension {
    cached_binary_path: Option<String>,
}

impl SabikExtension {
    fn language_server_binary_path(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<String> {
        if let Some(path) = worktree.which("sabik") {
            return Ok(path);
        }

        if let Some(path) = &self.cached_binary_path {
            if fs::metadata(path).map(|m| m.is_file()).unwrap_or(false) {
                return Ok(path.clone());
            }
        }

        zed::set_language_server_installation_status(
            language_server_id,
            &zed::LanguageServerInstallationStatus::CheckingForUpdate,
        );

        let release = zed::latest_github_release(
            "xarhang/sabik",
            zed::GithubReleaseOptions {
                require_assets: true,
                pre_release: false,
            },
        )?;

        let (platform, arch) = zed::current_platform();
        let (asset_name, file_type, bin_name) = match (platform, arch) {
            (zed::Os::Linux, zed::Architecture::X8664) => (
                "sabik-linux-x86_64.tar.gz",
                zed::DownloadedFileType::GzipTar,
                "sabik",
            ),
            (zed::Os::Linux, zed::Architecture::Aarch64) => (
                "sabik-linux-aarch64.tar.gz",
                zed::DownloadedFileType::GzipTar,
                "sabik",
            ),
            (zed::Os::Mac, zed::Architecture::Aarch64) => (
                "sabik-macos-aarch64.tar.gz",
                zed::DownloadedFileType::GzipTar,
                "sabik",
            ),
            (zed::Os::Windows, zed::Architecture::X8664) => (
                "sabik-windows-x86_64.zip",
                zed::DownloadedFileType::Zip,
                "sabik.exe",
            ),
            _ => {
                return Err(format!(
                    "Unsupported platform for Sabik auto-download: {platform:?}-{arch:?}. Install `sabik` via `pip install sabik` or `cargo install sabik`."
                ));
            }
        };

        let asset = release
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .ok_or_else(|| format!("Release {} missing asset {asset_name}", release.version))?;

        let version_dir = format!("sabik-{}", release.version);
        let binary_path = format!("{version_dir}/{bin_name}");

        if !fs::metadata(&binary_path)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            zed::set_language_server_installation_status(
                language_server_id,
                &zed::LanguageServerInstallationStatus::Downloading,
            );

            zed::download_file(&asset.download_url, &version_dir, file_type)
                .map_err(|e| format!("Failed to download Sabik binary: {e}"))?;
            zed::make_file_executable(&binary_path)?;

            if let Ok(entries) = fs::read_dir(".") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name != version_dir.as_str() {
                        let _ = fs::remove_dir_all(entry.path());
                    }
                }
            }
        }

        self.cached_binary_path = Some(binary_path.clone());
        Ok(binary_path)
    }
}

impl zed::Extension for SabikExtension {
    fn new() -> Self {
        Self {
            cached_binary_path: None,
        }
    }

    fn language_server_command(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<zed::Command> {
        let binary_path = self.language_server_binary_path(language_server_id, worktree)?;
        Ok(zed::Command {
            command: binary_path,
            args: vec!["lsp".to_string()],
            env: Default::default(),
        })
    }
}

zed::register_extension!(SabikExtension);
