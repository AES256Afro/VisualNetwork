# PyInstaller spec: `python build.py` (or `pyinstaller VisualNetwork.spec`) builds
# dist/VisualNetwork.app on macOS and dist/VisualNetwork/VisualNetwork.exe on Windows.
import os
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

version_info = None
if sys.platform == "win32":
    # Explorer shows these under Properties > Details. An exe without them also looks more like malware to
    # Windows Defender's machine-learning checks.
    from PyInstaller.utils.win32 import versioninfo as vi
    nums = tuple(int(x) for x in __version__.split(".")) + (0,)
    strings = [vi.StringStruct(k, v) for k, v in [
        ("CompanyName", "AES256Afro"), ("FileDescription", "VisualNetwork"), ("FileVersion", __version__),
        ("InternalName", "VisualNetwork"), ("LegalCopyright", "AES256Afro"), ("OriginalFilename", "VisualNetwork.exe"),
        ("ProductName", "VisualNetwork"), ("ProductVersion", __version__)]]
    version_info = vi.VSVersionInfo(
        ffi=vi.FixedFileInfo(filevers=nums, prodvers=nums),
        kids=[vi.StringFileInfo([vi.StringTable("040904B0", strings)]), vi.VarFileInfo([vi.VarStruct("Translation", [1033, 1200])])])

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="VisualNetwork",
    console=False,
    icon="assets/icon.png",
    version=version_info,
    # build.py sets universal2 when the Python can build for Apple silicon and Intel.
    target_arch=os.environ.get("VN_TARGET_ARCH"),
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
