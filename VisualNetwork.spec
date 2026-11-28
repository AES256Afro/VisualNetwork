# PyInstaller spec: `python build.py` (or `pyinstaller VisualNetwork.spec`) builds
# dist/VisualNetwork.app on macOS and dist/VisualNetwork/VisualNetwork.exe on Windows.
import sys

sys.path.insert(0, SPECPATH)
from visualnetwork import __version__
from visualnetwork.discover import MDNS_SERVICES

a = Analysis(
    ["app.py"],
    pathex=[SPECPATH],
    datas=[("static", "static")],
    excludes=["tkinter", "PIL", "PyInstaller", "pytest"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="VisualNetwork",
    console=False,
    icon="assets/icon.png",
)
coll = COLLECT(exe, a.binaries, a.datas, name="VisualNetwork")

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="VisualNetwork.app",
        icon="assets/icon.png",
        bundle_identifier="io.github.aes256afro.visualnetwork",
        version=__version__,
        info_plist={
            "CFBundleShortVersionString": __version__,
            "CFBundleVersion": __version__,
            "LSMinimumSystemVersion": "12.0",
            "NSHighResolutionCapable": True,
            # macOS asks the user before an app may talk to devices on the LAN; this is the text it shows.
            "NSLocalNetworkUsageDescription": "VisualNetwork finds and identifies the devices on your network and checks them for open ports.",
            "NSBonjourServices": [s.removesuffix(".local") for s in MDNS_SERVICES if not s.startswith("_services")],
        },
    )
