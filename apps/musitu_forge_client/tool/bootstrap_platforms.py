#!/usr/bin/env python3
"""Generate and harden MUSITU FORGE Flutter platform shells.

This script is intentionally deterministic and secret-free. It does not create
signing identities, provisioning profiles, keystores, API tokens, device queue
keys, or production release authority.
"""

from __future__ import annotations

import json
import plistlib
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args: str) -> None:
    # Windows ships the SDK entry point as flutter.bat, which CreateProcess does
    # not find from a bare "flutter"; resolve it explicitly on every platform.
    executable = shutil.which(args[0]) or shutil.which(args[0] + ".bat") or args[0]
    subprocess.run((executable, *args[1:]), cwd=ROOT, check=True)


def write_plist(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        plistlib.dump(data, handle, sort_keys=True)


def patch_ios() -> None:
    info = ROOT / "ios" / "Runner" / "Info.plist"
    if info.exists():
        with info.open("rb") as handle:
            data = plistlib.load(handle)
        data["NSCameraUsageDescription"] = (
            "MUSITU FORGE captures permitted field-service evidence."
        )
        data["NSMicrophoneUsageDescription"] = (
            "MUSITU FORGE records audio only when an authorized evidence workflow explicitly enables it."
        )
        data["NSPhotoLibraryUsageDescription"] = (
            "MUSITU FORGE imports permitted field-service evidence selected by the user."
        )
        write_plist(info, data)

    entitlements = ROOT / "ios" / "Runner" / "Runner.entitlements"
    write_plist(entitlements, {"keychain-access-groups": []})

    pbxproj = ROOT / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    if pbxproj.exists():
        text = pbxproj.read_text(encoding="utf-8")
        if "CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;" not in text:
            pattern = re.compile(r"(?m)^(\s*)PRODUCT_BUNDLE_IDENTIFIER = ([^;]+);$")

            def add_entitlements(match: re.Match[str]) -> str:
                full = match.group(0)
                if "RunnerTests" in full:
                    return full
                indent = match.group(1)
                return (
                    f"{indent}CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;\n"
                    f"{full}"
                )

            text = pattern.sub(add_entitlements, text)
            pbxproj.write_text(text, encoding="utf-8")


def patch_macos_entitlements() -> None:
    for name in ("DebugProfile.entitlements", "Release.entitlements"):
        path = ROOT / "macos" / "Runner" / name
        if not path.exists():
            continue
        with path.open("rb") as handle:
            data = plistlib.load(handle)
        data["com.apple.security.files.user-selected.read-only"] = True
        data["com.apple.security.network.client"] = True
        data["keychain-access-groups"] = []
        write_plist(path, data)


def patch_android() -> None:
    kts = ROOT / "android" / "app" / "build.gradle.kts"
    groovy = ROOT / "android" / "app" / "build.gradle"
    if kts.exists():
        text = kts.read_text(encoding="utf-8")
        text = text.replace("minSdk = flutter.minSdkVersion", "minSdk = 24")
        kts.write_text(text, encoding="utf-8")
    elif groovy.exists():
        text = groovy.read_text(encoding="utf-8")
        text = re.sub(r"minSdkVersion\s+flutter\.minSdkVersion", "minSdkVersion 24", text)
        groovy.write_text(text, encoding="utf-8")

    manifest = ROOT / "android" / "app" / "src" / "main" / "AndroidManifest.xml"
    if manifest.exists():
        text = manifest.read_text(encoding="utf-8")
        permissions = [
            '<uses-permission android:name="android.permission.INTERNET" />',
            '<uses-permission android:name="android.permission.CAMERA" />',
        ]
        for permission in permissions:
            if permission not in text:
                end = text.find(">") + 1
                text = text[:end] + "\n    " + permission + text[end:]
        app_tag = re.search(r"<application\b[^>]*>", text, flags=re.DOTALL)
        if app_tag:
            original = app_tag.group(0)
            hardened = original
            for attribute, value in (
                ("android:allowBackup", "false"),
                ("android:fullBackupContent", "false"),
                ("android:usesCleartextTraffic", "false"),
            ):
                if attribute not in hardened:
                    hardened = hardened[:-1] + f' {attribute}="{value}">'
            text = text.replace(original, hardened, 1)
        manifest.write_text(text, encoding="utf-8")


def patch_web() -> None:
    manifest = ROOT / "web" / "manifest.json"
    if manifest.exists():
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data.update(
            {
                "name": "MUSITU FORGE",
                "short_name": "FORGE",
                "description": "MUSITU field intelligence and evidence client",
                "display": "standalone",
                "background_color": "#07110F",
                "theme_color": "#07110F",
            }
        )
        manifest.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    index = ROOT / "web" / "index.html"
    if index.exists():
        text = index.read_text(encoding="utf-8")
        if 'name="theme-color"' not in text:
            text = text.replace(
                "<head>",
                '<head>\n  <meta name="theme-color" content="#07110F">',
                1,
            )
        index.write_text(text, encoding="utf-8")


TEMPLATE_WIDGET_TEST = ROOT / "test" / "widget_test.dart"


def remove_generated_template_test(existed_before: bool) -> None:
    # `flutter create .` adds a counter-app test that references `MyApp`, which
    # this product does not define. Remove it only if create just generated it.
    if existed_before or not TEMPLATE_WIDGET_TEST.is_file():
        return
    if "MyApp" in TEMPLATE_WIDGET_TEST.read_text(encoding="utf-8"):
        TEMPLATE_WIDGET_TEST.unlink()


def main() -> None:
    template_test_existed = TEMPLATE_WIDGET_TEST.exists()
    run(
        "flutter",
        "create",
        "--org",
        "com.musitu",
        "--project-name",
        "musitu_forge_client",
        "--platforms=android,ios,web,windows,macos,linux",
        ".",
    )
    remove_generated_template_test(template_test_existed)
    patch_android()
    patch_ios()
    patch_macos_entitlements()
    patch_web()
    run("flutter", "pub", "get")
    print(
        "MUSITU FORGE platform shells generated and hardened. "
        "No signing or device secret material was created."
    )


if __name__ == "__main__":
    main()
