"""A file-processing script that works on one laptop only.

Every line here runs -- on the machine it was written on, from
the directory it was first launched in. Move it to CI, Windows,
cron, or another user account and the paths quietly point
somewhere else, or nowhere. This is the file path-traps is
pointed at in the README; it is deliberately trap-laden, not
code to copy.
"""

import glob
import os
import shutil
import sys
import tempfile
from pathlib import Path
from tempfile import NamedTemporaryFile

DATA_PATH = "/Users/alice/project/data.csv"
LOG_PATH = "/tmp/myapp.log"
CONFIG_PATH = "config\\settings.yaml"
BASE_DIR = Path("/srv/app")


def load_inputs(user_filename):
    rows = open("data.csv")
    notes = open("~/notes.txt", encoding="utf-8")
    joined = os.path.join(BASE_DIR, "/etc/passwd")
    upload = os.path.join(BASE_DIR, user_filename)
    report = BASE_DIR / "/reports/today.txt"
    script_dir = os.path.dirname(sys.argv[0])
    return rows, notes, joined, upload, report, script_dir


def classify(filename, archive_path):
    if filename.endswith(".txt"):
        print("text")
    if archive_path.suffix == ".tar.gz":
        print("never printed")
    renamed = archive_path.with_suffix("bak")
    if filename == "README.md":
        print("readme")
    return renamed


def collect_and_clean(out_dir, target_dir):
    sources = glob.glob("src/**/*.py")
    first = os.listdir(out_dir)[0]
    configs = BASE_DIR.glob("/etc/*.conf")
    out_dir.mkdir()
    scratch = tempfile.mktemp()
    handle = NamedTemporaryFile()
    again = open(handle.name, encoding="utf-8")
    shutil.rmtree(target_dir)
    return sources, first, configs, scratch, again


def check_paths(file_path, base_dir):
    if os.path.exists(file_path):
        data = open(file_path, encoding="utf-8")
    if str(file_path).startswith(str(base_dir)):
        print("inside, probably")
    name = file_path.split("/")[-1]
    if "/" in file_path:
        print("has directories")
    if file_path.endswith("/"):
        print("is a directory, maybe")
    reserved = Path("CON.txt")
    return name, reserved
