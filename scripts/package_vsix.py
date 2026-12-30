#!/usr/bin/env python3
"""Zero-dependency VS Code / Cursor `.vsix` packager for `editors/vscode/`.

Uses only the Python standard library (`zipfile`, `json`, `xml.sax.saxutils`).
"""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

EXT_CONTENT_TYPES = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".json" ContentType="application/json" />
  <Default Extension=".js" ContentType="application/javascript" />
  <Default Extension=".md" ContentType="text/markdown" />
  <Default Extension=".vsixmanifest" ContentType="text/xml" />
  <Default Extension=".svg" ContentType="image/svg+xml" />
  <Default Extension=".png" ContentType="image/png" />
  <Default Extension=".gif" ContentType="image/gif" />
</Types>
"""


def build_manifest(
    pkg: dict,
    has_license: bool = False,
    has_changelog: bool = False,
    icon_rel: str | None = None,
) -> str:
    publisher = escape(str(pkg["publisher"]))
    name = escape(str(pkg["name"]))
    version = escape(str(pkg["version"]))
    display_name = escape(str(pkg.get("displayName", name)))
    description = escape(str(pkg.get("description", "")))
    categories = ",".join(escape(str(c)) for c in pkg.get("categories", []))
    vscode_engine = escape(str(pkg.get("engines", {}).get("vscode", "^1.85.0")))
    repo_url = "https://github.com/xarhang/sabik"
    banner = pkg.get("galleryBanner") if isinstance(pkg.get("galleryBanner"), dict) else {}
    branding_props = ""
    if banner.get("color"):
        branding_props += f'\n      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="{escape(str(banner["color"]))}" />'
    if banner.get("theme"):
        branding_props += f'\n      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="{escape(str(banner["theme"]))}" />'
    icon_tag = (
        f"\n    <Icon>extension/{escape(icon_rel)}</Icon>"
        if icon_rel
        else ""
    )
    icon_asset = (
        f'\n    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/{escape(icon_rel)}" Addressable="true" />'
        if icon_rel
        else ""
    )
    license_asset = (
        '\n    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />'
        if has_license
        else ""
    )
    changelog_asset = (
        '\n    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true" />'
        if has_changelog
        else ""
    )
    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}" />
    <DisplayName>{display_name}</DisplayName>
    <Description xml:space="preserve">{description}</Description>
    <Categories>{categories}</Categories>
    <GalleryFlags>Public</GalleryFlags>{icon_tag}
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{vscode_engine}" />{branding_props}
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="{repo_url}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="{repo_url}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="{repo_url}/issues" />
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />{changelog_asset}{license_asset}{icon_asset}
  </Assets>
</PackageManifest>
"""


def package_vsix(ext_dir: Path, out_target: Path) -> Path:
    manifest_path = ext_dir / "package.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing {manifest_path}")
    pkg = json.loads(manifest_path.read_text(encoding="utf-8"))
    vsix_name = f"{pkg['name']}-{pkg['version']}.vsix"

    if out_target.suffix.lower() == ".vsix":
        out_path = out_target
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        out_target.mkdir(parents=True, exist_ok=True)
        out_path = out_target / vsix_name

    skip_names = {".git", ".DS_Store", "__pycache__", "node_modules"}
    files = sorted(
        p
        for p in ext_dir.rglob("*")
        if p.is_file()
        and not any(part in skip_names for part in p.relative_to(ext_dir).parts)
        and p.suffix.lower() != ".vsix"
    )

    has_license = (ext_dir / "LICENSE").is_file()
    has_changelog = (ext_dir / "CHANGELOG.md").is_file()
    raw_icon = pkg.get("icon")
    icon_rel = None
    if isinstance(raw_icon, str) and (ext_dir / raw_icon).is_file():
        icon_rel = Path(raw_icon).as_posix()
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", EXT_CONTENT_TYPES)
        zf.writestr(
            "extension.vsixmanifest",
            build_manifest(
                pkg,
                has_license=has_license,
                has_changelog=has_changelog,
                icon_rel=icon_rel,
            ),
        )
        for f in files:
            rel = f.relative_to(ext_dir).as_posix()
            zf.write(f, f"extension/{rel}")
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package editors/vscode into a .vsix archive.")
    parser.add_argument(
        "--src",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "editors" / "vscode",
        help="Path to VS Code extension directory",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("dist"),
        help="Output directory or .vsix file path",
    )
    args = parser.parse_args(argv)
    out = package_vsix(args.src.resolve(), args.out)
    print(f"Packaged {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
