"""Download pinned dataset files into a local cache.

The cache is ``$MOBIUSGUARD_CACHE``, else ``~/.cache/mobiusguard``. Nothing is written
into the repository.
"""

from __future__ import annotations

import hashlib
import importlib
import os
import urllib.request
from pathlib import Path
from typing import Any

from .ledger import Remote, Source


def cache_dir() -> Path:
    root = os.environ.get("MOBIUSGUARD_CACHE") or Path.home() / ".cache" / "mobiusguard"
    return Path(root)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _fetch_columns(remote: Remote) -> Path:
    """Only some columns of a pinned Parquet file, read with HTTP range requests, so a
    dataset's screenshots are never downloaded. Cached by repo, revision, file and columns."""
    key = hashlib.sha256("\0".join(remote.columns).encode()).hexdigest()[:12]
    dest = (
        cache_dir()
        / "hf-columns"
        / remote.location
        / remote.revision
        / f"{remote.path}.{key}.parquet"
    )
    if dest.exists():
        return dest
    hub: Any = importlib.import_module("huggingface_hub")
    pq: Any = importlib.import_module("pyarrow.parquet")
    pa: Any = importlib.import_module("pyarrow")
    fs = hub.HfFileSystem()
    path = f"datasets/{remote.location}@{remote.revision}/{remote.path}"
    with fs.open(path, "rb", block_size=1 << 18) as fh:
        groups = pq.ParquetFile(fh).metadata.num_row_groups

    def group(i: int) -> Any:
        # One connection per row group and small blocks: only the named columns' bytes are
        # read, not the large columns stored between them (BrowseSafe++'s screenshots).
        with fs.open(path, "rb", block_size=1 << 18) as fh:
            return pq.ParquetFile(fh).read_row_group(i, columns=list(remote.columns))

    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=8) as pool:
        table = pa.concat_tables(list(pool.map(group, range(groups))))
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    pq.write_table(table, tmp)
    tmp.replace(dest)
    return dest


def local_path(name: str, sha256: str) -> Path:
    return cache_dir() / "local" / sha256 / Path(name).name


def install_local(path: Path) -> tuple[Path, str]:
    """Copy a file we made (never published) into the cache, where a ``local`` source
    pinned to its sha256 finds it. Returns where it went and the sha256 to pin."""
    sha = _sha256(path)
    dest = local_path(path.name, sha)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        tmp.write_bytes(path.read_bytes())
        tmp.replace(dest)
    return dest, sha


def fetch_file(remote: Remote) -> Path:
    if remote.kind == "local":
        dest = local_path(remote.location, remote.sha256)
        if not dest.exists():
            raise FileNotFoundError(
                f"{remote.location} ({remote.sha256[:12]}) is not in {dest.parent.parent}: "
                "copy it to this machine and run `mobiusguard-eval train-install FILE`"
            )
        if _sha256(dest) != remote.sha256:
            raise ValueError(f"sha256 mismatch for {dest}")
        return dest
    if remote.kind == "hf_dataset" and remote.columns:
        return _fetch_columns(remote)
    if remote.kind == "hf_dataset":
        hub: Any = importlib.import_module("huggingface_hub")
        return Path(
            hub.hf_hub_download(
                repo_id=remote.location,
                filename=remote.path,
                repo_type="dataset",
                revision=remote.revision,
                cache_dir=cache_dir() / "hf",
            )
        )
    dest = cache_dir() / "url" / remote.sha256 / Path(remote.location).name
    if dest.exists() and _sha256(dest) == remote.sha256:
        return dest
    if not remote.location.startswith("https://"):
        raise ValueError(f"only https URLs: {remote.location}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(remote.location, timeout=60) as resp:  # noqa: S310 - https only
        tmp.write_bytes(resp.read())
    got = _sha256(tmp)
    if got != remote.sha256:
        tmp.unlink()
        raise ValueError(f"sha256 mismatch for {remote.location}: {got}")
    tmp.replace(dest)
    return dest


def fetch(source: Source) -> list[Path]:
    """Local paths of all of a source's files, downloading what is missing."""
    return [fetch_file(f) for f in source.files]
