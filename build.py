#!/usr/bin/env python3
"""Package app.py as a double-clickable app with PyInstaller.

  .venv/bin/pip install -r requirements.txt pyinstaller pillow
  .venv/bin/python build.py

macOS: dist/VisualNetwork.app and dist/VisualNetwork-<version>-macos-<arch>.zip
Windows: dist/VisualNetwork/VisualNetwork.exe and dist/VisualNetwork-<version>-windows-x64.zip

On macOS with a universal2 Python (the python.org installer's), the app is
built for Apple silicon and Intel and the zip is named -macos-universal.
Optional signing and notarisation, without which the app is ad-hoc signed:
  VN_SIGN_IDENTITY   a "Developer ID Application" identity (name or SHA-1)
  VN_NOTARY_PROFILE  a notarytool keychain profile (xcrun notarytool store-credentials)
"""
import glob
import importlib.metadata
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile

from visualnetwork import __version__

ROOT = os.path.dirname(os.path.abspath(__file__))
APP = "dist/VisualNetwork.app"


def pyinstaller(env=None):
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "VisualNetwork.spec"],
                   check=True, env=env)


def archs(path):
    out = subprocess.run(["lipo", "-archs", path], capture_output=True, text=True)
    return out.stdout.split() if out.returncode == 0 else None


def fuse_thin_packages():
    """Give every single-architecture extension in this environment its other slice.

    pip installs each compiled package for the running architecture only, and
    PyInstaller refuses a universal2 build with any single-architecture binary.
    The same version's wheel for the other architecture is fetched and merged
    with lipo; the result loads the same as before on this Mac.
    """
    other = "x86_64" if platform.machine() == "arm64" else "arm64"
    abi = "cp%d%d" % sys.version_info[:2]
    for dist in importlib.metadata.distributions():
        thin = [f for f in dist.files or ()
                if f.suffix in (".so", ".dylib") and len(archs(str(f.locate())) or ()) == 1]
        if not thin:
            continue
        name, version = dist.metadata["Name"], dist.version
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", "--only-binary=:all:",
                            "--platform", "macosx_11_0_" + other, "--python-version", "%d.%d" % sys.version_info[:2],
                            "--implementation", "cp", "--abi", abi, "--abi", "abi3", "--abi", "none",
                            "-d", tmp, f"{name}=={version}"], check=True)
            with zipfile.ZipFile(glob.glob(os.path.join(tmp, "*.whl"))[0]) as z:
                for f in thin:
                    here = str(f.locate())
                    there = z.extract(str(f).replace(os.sep, "/"), tmp)
                    subprocess.run(["lipo", "-create", here, there, "-output", here + ".fused"], check=True)
                    os.replace(here + ".fused", here)
        print(f"fused {name} {version} ({len(thin)} file(s))")


def check_universal():
    thin = []
    for folder, _, files in os.walk(APP):
        for name in files:
            path = os.path.join(folder, name)
            a = archs(path)
            if a is not None and sorted(a) != ["arm64", "x86_64"]:
                thin.append(path)
    if thin:
        sys.exit("Single-architecture binaries left in the app:\n  " + "\n  ".join(thin))


def sign(identity):
    # Notarisation requires every binary signed with the Developer ID, a secure
    # timestamp and the hardened runtime; inner binaries first, bundle last.
    main_exe = os.path.join(APP, "Contents", "MacOS", "VisualNetwork")
    for folder, _, files in os.walk(os.path.join(APP, "Contents")):
        for name in files:
            path = os.path.join(folder, name)
            if path != main_exe and archs(path) is not None:
                subprocess.run(["codesign", "--force", "--timestamp", "--options", "runtime", "--sign", identity, path],
                               check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["codesign", "--force", "--timestamp", "--options", "runtime", "--entitlements", "entitlements.plist",
                    "--sign", identity, APP], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--deep", APP], check=True)


def zip_app(zip_path):
    if os.path.exists(zip_path):
        os.remove(zip_path)
    # ditto keeps the bundle's symlinks and code signature intact; a plain zip breaks them.
    subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", APP, zip_path], check=True)


def build_mac():
    identity, profile = os.environ.get("VN_SIGN_IDENTITY"), os.environ.get("VN_NOTARY_PROFILE")
    if profile and not identity:
        sys.exit("VN_NOTARY_PROFILE needs VN_SIGN_IDENTITY")
    universal = sorted(archs(sys.executable) or ()) == ["arm64", "x86_64"]
    env = dict(os.environ)
    if universal:
        fuse_thin_packages()
        env["VN_TARGET_ARCH"] = "universal2"
    pyinstaller(env)
    if universal:
        check_universal()
    if identity:
        sign(identity)
    zip_path = f"dist/VisualNetwork-{__version__}-macos-{'universal' if universal else platform.machine()}.zip"
    zip_app(zip_path)
    if profile:
        subprocess.run(["xcrun", "notarytool", "submit", zip_path, "--keychain-profile", profile, "--wait"], check=True)
        subprocess.run(["xcrun", "stapler", "staple", APP], check=True)
        subprocess.run(["spctl", "--assess", "--type", "execute", "--verbose", APP], check=True)
        # Re-zip so the download carries the stapled ticket and opens offline.
        zip_app(zip_path)
    print(f"\nBuilt {APP} and {zip_path}")


def build_other():
    pyinstaller()
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower(), platform.machine().lower())
    base = f"dist/VisualNetwork-{__version__}-{'windows' if os.name == 'nt' else 'linux'}-{arch}"
    shutil.make_archive(base, "zip", "dist", "VisualNetwork")
    print(f"\nBuilt dist/VisualNetwork/ and {base}.zip")


def main():
    os.chdir(ROOT)
    if sys.platform == "darwin":
        build_mac()
    else:
        build_other()


if __name__ == "__main__":
    main()
