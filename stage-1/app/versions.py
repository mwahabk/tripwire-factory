"""Versions and ranges (spec section 3)."""
import functools
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


@functools.lru_cache(maxsize=65536)
def _parse(text):
    found = _VERSION.fullmatch(text)
    if not found:
        raise ValueError("not a version: %r" % (text,))
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def parse_version(text):
    """'1.10.0' -> (1, 10, 0). Raises ValueError for anything that is not a version."""
    if not isinstance(text, str):
        raise ValueError("not a version: %r" % (text,))
    return _parse(text)


def fmt_version(version):
    """(1, 10, 0) -> '1.10.0'."""
    return "%d.%d.%d" % version


def in_range(version, bounds):
    """Whether `version` is inside one (introduced, fixed) pair; None means unbounded."""
    introduced, fixed = bounds
    return (introduced is None or version >= introduced) and (fixed is None or version < fixed)


def in_ranges(version, ranges):
    """Whether `version` is inside any of the (introduced, fixed) pairs."""
    for bounds in ranges:
        if in_range(version, bounds):
            return True
    return False
