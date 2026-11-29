#!/usr/bin/env python3
"""Package app.py as a double-clickable app with PyInstaller.

  .venv/bin/pip install -r requirements.txt pyinstaller pillow
  .venv/bin/python build.py

macOS: dist/VisualNetwork.app and dist/VisualNetwork-<version>-macos-<arch>.zip
Windows: dist/VisualNetwork/VisualNetwork.exe and dist/VisualNetwork-<version>-windows-x64.zip
"""
import os
import platform
import shutil
import subprocess
import sys

from visualnetwork import __version__

ROOT = os.path.dirname(os.path.abspath(__file__))


def main():
    os.chdir(ROOT)
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "VisualNetwork.spec"], check=True)
    if sys.platform == "darwin":
        # PyInstaller builds for the running Python's architecture only, so name the zip after it.
        zip_path = f"dist/VisualNetwork-{__version__}-macos-{platform.machine()}.zip"
        # ditto keeps the bundle's symlinks and code signature intact; a plain zip breaks them.
        subprocess.run(["ditto", "-c", "-k", "--keepParent", "dist/VisualNetwork.app", zip_path], check=True)
        print(f"\nBuilt dist/VisualNetwork.app and {zip_path}")
    else:
        arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower(), platform.machine().lower())
        base = f"dist/VisualNetwork-{__version__}-{'windows' if os.name == 'nt' else 'linux'}-{arch}"
        shutil.make_archive(base, "zip", "dist", "VisualNetwork")
        print(f"\nBuilt dist/VisualNetwork/ and {base}.zip")


if __name__ == "__main__":
    main()
