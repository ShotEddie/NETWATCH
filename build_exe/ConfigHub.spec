import os

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

a = Analysis(
    [os.path.join(ROOT, "confighub.py")],
    pathex=[ROOT],
    datas=[(os.path.join(ROOT, "ui"), "ui")],
    hiddenimports=["sources", "yaml", "werkzeug.serving"],
    excludes=["tkinter", "unittest", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="ConfigHub",
    icon=os.path.join(ROOT, "ui", "favicon.ico"),
    console=True,
    upx=False,
    runtime_tmpdir=None,
)
