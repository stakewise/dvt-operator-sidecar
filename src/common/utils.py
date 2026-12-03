import asyncio
import functools
import tomllib
from pathlib import Path


def format_error(e: Exception) -> str:
    if isinstance(e, asyncio.TimeoutError):
        # str(e) returns empty string
        return repr(e)

    return str(e)


@functools.cache
def get_project_meta() -> dict:
    toml_path = Path() / 'pyproject.toml'

    with toml_path.open(mode='rb') as pyproject:
        return tomllib.load(pyproject)


def get_project_version() -> str:
    # Release tags are prefixed with `v` (e.g. `v1.2.0`), pyproject.toml holds the PEP 440 version
    return 'v' + get_project_meta()['project']['version']


def get_project_db_version() -> int:
    db_version = get_project_meta()['tool']['migration']['db_version']
    return int(db_version)
