"""Where files live. From source, everything stays in the project folder. In a packaged app the bundle is
read-only (and replaced on update), so settings, the device list and the vendor database go to the
per-user application data folder instead."""
import os
import sys

FROZEN = getattr(sys, "frozen", False)
PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESOURCES = getattr(sys, "_MEIPASS", PROJECT) if FROZEN else PROJECT


def _user_data_dir():
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/VisualNetwork")
    if sys.platform == "win32":
        return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "VisualNetwork")
    return os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "visualnetwork")


STATIC = os.path.join(RESOURCES, "static")
DATA = _user_data_dir() if FROZEN else os.path.join(PROJECT, "data")
CONFIG = os.path.join(DATA, "config.json") if FROZEN else os.path.join(PROJECT, "config.json")
DEVICES = os.path.join(DATA, "devices.json")
OUI = os.path.join(DATA, "oui.csv")
LOG = os.path.join(DATA, "visualnetwork.log")
