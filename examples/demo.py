"""Small examples for the CloseFlow CLI."""

import json
from pathlib import Path


def read_settings(path):
    stream = open(path, encoding="utf-8")
    data = json.load(stream)
    stream.close()
    return data


def read_settings_safely(path: Path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def release(stream):
    stream.close()


def write_if_requested(path, keep_empty: bool):
    stream = open(path, "w", encoding="utf-8")
    if keep_empty:
        return
    try:
        stream.write("ready\n")
    finally:
        release(stream)
