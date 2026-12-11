"""Optional S3 storage for the database and reports, so the tool can run on
ephemeral compute (Lambda, ECS/Fargate, CI runners) and keep its history."""
from __future__ import annotations

import contextlib
import tempfile
from pathlib import Path
from typing import Iterator


def split_uri(uri: str) -> tuple[str, str]:
    bucket, _, key = uri[len("s3://"):].partition("/")
    return bucket, key


@contextlib.contextmanager
def local_database(location: Path | str, write_back: bool = True) -> Iterator[Path]:
    """Yield a local path for the SQLite DB; download/upload it when location is s3://."""
    if not str(location).startswith("s3://"):
        yield Path(location)
        return
    import boto3
    from botocore.exceptions import ClientError

    s3 = boto3.client("s3")
    bucket, key = split_uri(str(location))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sareview.db"
        try:
            s3.download_file(bucket, key, str(path))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey"):
                raise  # first run creates it; anything else (e.g. AccessDenied) is a real error
        yield path
        if write_back:
            s3.upload_file(str(path), bucket, key)


def upload_reports(paths: list[Path], prefix_uri: str) -> list[str]:
    import boto3

    s3 = boto3.client("s3")
    bucket, prefix = split_uri(prefix_uri)
    uris = []
    for p in paths:
        key = f"{prefix.rstrip('/')}/{p.name}" if prefix else p.name
        s3.upload_file(str(p), bucket, key)
        uris.append(f"s3://{bucket}/{key}")
    return uris
