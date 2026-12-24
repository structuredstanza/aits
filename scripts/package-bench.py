#!/usr/bin/env python3
"""Zero-dependency VSIX packager for AITS Bench (studio/)."""

from __future__ import annotations

import json
import sys
import zipfile
from html import escape
from pathlib import Path

INCLUDE_ROOT_FILES = ("package.json",)
INCLUDE_DIRS = ("src", "media", "bin", "atlas", "docs")
EXCLUDE_DIRS = {"test", "node_modules", "__pycache__", ".git"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}
EXCLUDE_NAMES = {".DS_Store"}

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension=".json" ContentType="application/json"/>
  <Default Extension=".js" ContentType="application/javascript"/>
  <Default Extension=".css" ContentType="text/css"/>
  <Default Extension=".svg" ContentType="image/svg+xml"/>
  <Default Extension=".md" ContentType="text/markdown"/>
  <Default Extension=".txt" ContentType="text/plain"/>
  <Default Extension=".vsixmanifest" ContentType="text/xml"/>
</Types>
"""


def build_vsix_manifest(pkg: dict) -> str:
    name = escape(str(pkg["name"]), quote=True)
    display_name = escape(str(pkg.get("displayName", pkg["name"])), quote=True)
    version = escape(str(pkg["version"]), quote=True)
    publisher = escape(str(pkg["publisher"]), quote=True)
    description = escape(str(pkg.get("description", "")), quote=False)
    vscode_engine = escape(str(pkg.get("engines", {}).get("vscode", "^1.85.0")), quote=True)

    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}"/>
    <DisplayName>{display_name}</DisplayName>
    <Description xml:space="preserve">{description}</Description>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{vscode_engine}"/>
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
  </Assets>
</PackageManifest>
"""


def iter_extension_files(studio_dir: Path):
    for rel_name in INCLUDE_ROOT_FILES:
        candidate = studio_dir / rel_name
        if candidate.is_file():
            yield candidate, Path("extension") / rel_name

    for dir_name in INCLUDE_DIRS:
        base = studio_dir / dir_name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(studio_dir)
            if any(part in EXCLUDE_DIRS for part in rel.parts):
                continue
            if path.name in EXCLUDE_NAMES or path.suffix in EXCLUDE_SUFFIXES:
                continue
            yield path, Path("extension") / rel


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    studio_dir = repo_root / "studio"
    pkg_path = studio_dir / "package.json"
    if not pkg_path.is_file():
        print(f"error: missing {pkg_path}", file=sys.stderr)
        return 1

    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    for key in ("name", "version", "publisher"):
        if not pkg.get(key):
            print(f"error: studio/package.json missing '{key}'", file=sys.stderr)
            return 1

    dist_dir = repo_root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    out_path = dist_dir / f"{pkg['name']}-{pkg['version']}.vsix"

    entries = list(iter_extension_files(studio_dir))
    manifest_xml = build_vsix_manifest(pkg)

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES_XML)
        zf.writestr("extension.vsixmanifest", manifest_xml)
        for src_path, arc_rel in entries:
            zf.write(src_path, arc_rel.as_posix())

    print(f"Packaged {out_path} ({len(entries) + 2} entries, {out_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
