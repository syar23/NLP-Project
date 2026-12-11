"""AWS Lambda entry point, for running the review on an EventBridge schedule.

Package the config with the function and set SAREVIEW_CONFIG to its path.
The config should use s3:// URIs for `database` and `report.dir`, since the
Lambda filesystem does not persist between invocations.
"""
from __future__ import annotations

import os

from .cli import main


def handler(event, context):
    argv = ["-c", os.environ.get("SAREVIEW_CONFIG", "sareview.yaml"), "-v", "run"]
    code = main(argv)
    if code not in (0, 1):  # 1 just means "findings exist"; anything else is a failure
        raise RuntimeError(f"service account review failed with exit code {code}")
    return {"exit_code": code}
