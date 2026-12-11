"""Package the built broker for the OCI managed Python 3.12 x86 runtime."""

from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


def main() -> None:
    if sys.version_info[:2] != (3, 12):
        raise SystemExit("Run the archive build with Python 3.12.")
    root = Path(__file__).resolve().parent.parent
    output = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else root / ".scratch-data" / "broker-function.zip"
    app = root / "backend" / "app"
    if not any((app / "static" / "assets").glob("*.js")):
        raise SystemExit("Build the React frontend before packaging the function.")
    output.parent.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(dir=output.parent) as staging:
        archive = Path(staging)
        handler = archive / "function"
        handler.mkdir()
        shutil.copy2(root / "functions" / "func.py", handler / "func.py")
        shutil.copytree(app, handler / "app", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        subprocess.run(
            ["uv", "pip", "install", "--target", str(archive / "python"), "--python", sys.executable,
             "--python-platform", "x86_64-manylinux_2_28", "--only-binary", ":all:",
             "--requirements", str(root / "backend" / "requirements-runtime.txt")],
            check=True,
        )
        with NamedTemporaryFile(dir=output.parent, suffix=".zip", delete=False) as temp_file:
            package = Path(temp_file.name)
        try:
            with ZipFile(package, "w", compression=ZIP_DEFLATED) as zip_file:
                for directory in (handler, archive / "python"):
                    zip_file.write(directory, directory.name)
                    for item in sorted(directory.rglob("*")):
                        if item.is_file() and item.suffix != ".pyc":
                            zip_file.write(item, item.relative_to(archive).as_posix())
            package.replace(output)
        finally:
            package.unlink(missing_ok=True)
    print(f"{output} ({output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
