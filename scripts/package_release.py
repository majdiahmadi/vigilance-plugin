"""Build deterministic archives from the tested local packages."""

import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def pack(output, files):
    with ZipFile(output, "w") as archive:
        for source, name in sorted(files, key=lambda entry: entry[1]):
            info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, source.read_bytes())
        if archive.testzip() is not None:
            raise RuntimeError("Archive verification failed")


def main():
    out = DIST / "candidate"
    out.mkdir(parents=True, exist_ok=True)
    targets = []
    for host in ("claude-code", "antigravity"):
        package = DIST / "plugins" / host
        target = out / f"vigilance-{host}-0.1.0.zip"
        pack(target, [(file, file.relative_to(package).as_posix()) for file in package.rglob("*") if file.is_file()])
        targets.append(target)
    selected = [
        *ROOT.glob("core/src/vigilance/*"),
        ROOT / "core/Dockerfile", ROOT / "core/.dockerignore",
        ROOT / "core/pyproject.toml", ROOT / "core/uv.lock",
        *ROOT.glob("deployment/compose*.yaml"), ROOT / "deployment/.env.example",
        *ROOT.glob("docs/*.md"), ROOT / "README.md", ROOT / "LICENSE",
    ]
    target = out / "vigilance-core-deployment-0.1.0.zip"
    pack(target, [(file, file.relative_to(ROOT).as_posix()) for file in selected if file.is_file()])
    targets.append(target)
    targets.extend(sorted(out.glob("*.whl")))
    (out / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in targets),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
