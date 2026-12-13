"""Downloads pinned by SHA-256 (or by a git commit) into the cache."""

import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

from common import BuildError, cache_dir, clean_env, sha256


def name_of(source):
    if "git" in source:
        return f"{source['rev']}-{Path(source['git']).stem}.tar"
    return f"{source['sha256']}-{source['url'][0].rsplit('/', 1)[1]}"


def path_of(source):
    return cache_dir() / "sources" / name_of(source)


def archive(source):
    """The archive of `source`, downloaded on the first use."""
    path = path_of(source)
    if path.is_file():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".fetch-", dir=path.parent) as work:
        part = Path(work) / "part"
        if "git" in source:
            from_git(source, Path(work) / "repo", part)
        else:
            from_mirrors(source, part)
        os.replace(part, path)
    return path


def from_mirrors(source, part):
    errors = []
    for url in source["url"]:
        print(f"загрузка {url}", flush=True)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "nomad-build"})
            with urllib.request.urlopen(request, timeout=60) as answer, open(part, "wb") as out:
                shutil.copyfileobj(answer, out)
        except OSError as error:
            errors.append(f"{url}: {error}")
            continue
        digest = sha256(part)
        if digest == source["sha256"]:
            return
        errors.append(f"{url}: sha256 {digest}, нужен {source['sha256']}")
    raise BuildError("не удалось получить архив:\n  " + "\n  ".join(errors))


def from_git(source, repo, part):
    """The commit id is the checksum: git verifies what it receives."""
    print(f"загрузка {source['git']} {source['rev'][:12]}", flush=True)
    for command in (["init", "--quiet", "--bare", repo],
                    ["-C", repo, "fetch", "--quiet", "--depth=1", source["git"], source["rev"]],
                    ["-C", repo, "archive", "--format=tar", f"--prefix={repo.stem}/", f"--output={part}", source["rev"]]):
        done = subprocess.run(["git", *map(str, command)], env=clean_env(GIT_TERMINAL_PROMPT=0))
        if done.returncode:
            raise BuildError(f"git не получил {source['git']} {source['rev']}")


def unpack(path, dest):
    """Unpacks without the archive's single top directory."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".unpack-", dir=dest.parent) as work:
        with tarfile.open(path) as tar:
            tar.extractall(work, filter="data")
        top = list(Path(work).iterdir())
        if len(top) != 1 or not top[0].is_dir():
            raise BuildError(f"{path}: ожидается один каталог верхнего уровня")
        if dest.exists():
            shutil.rmtree(dest)
        top[0].rename(dest)
