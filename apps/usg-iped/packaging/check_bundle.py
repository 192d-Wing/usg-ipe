"""Negative checks on an offline ARM64 staging bundle, from the workspace root."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

import package


def rejected(case, action, message):
    try:
        action()
    except SystemExit as failure:
        if str(failure) != message:
            raise
    except subprocess.CalledProcessError as failure:
        if message != "signature" or failure.returncode != 1:
            raise
    else:
        raise RuntimeError("unexpected acceptance of " + case)
    print("rejected", case)


def check(src, pin, tmp):
    out = shutil.copytree(src, tmp / "candidate")

    def verify():
        package.verify("arm64", out, pin)

    verify()
    rejected("pin", lambda: package.verify("arm64", out, ""), "wrong witness")
    rejected("profile", lambda: package.verify("sse2", out, pin), "profile")
    for name in sorted(package.PAYLOAD | {"public", "signature", "manifest.json"}):
        with (out / name).open("ab") as stream:
            stream.write(b"x")
        reason = "payload digest" if name in package.PAYLOAD else "signature"
        rejected(name, verify, "wrong witness" if name == "public" else reason)
        if name == "usg-iped.debug":
            rejected("debug CRC", lambda: package.check_debug_link(
                out / "usg-iped", out / name), "wrong debug link")
        shutil.copyfile(src / name, out / name)
    (out / "extra").touch()
    rejected("extra", verify, "unexpected contents")
    (out / "extra").unlink()
    (out / "README.md").unlink()
    (out / "README.md").symlink_to((src / "README.md").resolve())
    rejected("symlink", verify, "file type")
    pins = tmp / "pins.json"
    pins.write_text('{"/unexpected":"missing"}')
    with patch.object(package.platform, "system", return_value="Linux"), \
         patch.object(package.platform, "machine", return_value="aarch64"), \
         patch.object(package, "run", side_effect=AssertionError("unexpected execution")):
        rejected("static runtime", lambda: package.native("arm64", src, pins),
                 "runtime pin mismatch")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]), sys.argv[2], Path(directory))
