"""Versions of the four ecosystems and their order (spec stage 2, "Versions").

`sortkey(ecosystem, text)` returns a hashable tuple. Within one ecosystem two versions are the
same version exactly when their keys are equal, and one is older than the other exactly when
its key is smaller. Keys of different ecosystems are never compared. Raises ValueError for
text that is not a version of the ecosystem, is not ASCII or is longer than 64 characters."""
import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64
_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_N, _N, _N))
_IDS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s))?(?:\+%s)?" % (_N, _N, _N, _IDS, _IDS))
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_N, _N, _N, _N, _N))
_CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % _N)
_NUMBER = re.compile(_N)
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_WIDTH = 104       # longer than the flat form of any crane part of at most 64 characters
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_CHAR = {"~": -1, ".": 300, "+": 301}


def _plain(text):
    found = _PLAIN.fullmatch(text)
    if not found:
        raise ValueError("not a plain version: %r" % (text,))
    return (int(found.group(1)), int(found.group(2)), int(found.group(3)))


def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError("not a wren version: %r" % (text,))
    core = (int(found.group(1)), int(found.group(2)), int(found.group(3)))
    if found.group(4) is None:
        return (core, 1, ())
    ids = []
    for ident in found.group(4).split("."):
        if re.fullmatch("[0-9]+", ident):
            if not _NUMBER.fullmatch(ident):
                raise ValueError("not a wren version: %r" % (text,))
            ids.append((1, int(ident)))      # a numeric identifier is newer than a name
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError("not a heron version: %r" % (text,))
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, count = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(numbers), _RANK[kind], int(count or 0))


def _flat(part):
    """A crane part as numbers: each run of non-digits (then 0 for its end) and each run of
    digits. Padded with zeros, so that a part that ends sorts as if followed by empty runs."""
    out = []
    for found in _RUNS.finditer(part):
        if found.end() == found.start():
            continue
        out.extend(_CHAR.get(c) or ord(c) for c in found.group(1))
        out.append(0)
        out.append(int(found.group(2) or 0))
    if len(out) > _WIDTH:
        raise ValueError("version part too long")
    out.extend([0] * (_WIDTH - len(out)))
    return tuple(out)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found or re.search("[0-9]{10}", text):
        raise ValueError("not a crane version: %r" % (text,))
    epoch, upstream, revision = found.groups()
    return (int(epoch or 0), _flat(upstream), _flat(revision or "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=262144)
def _key(ecosystem, text):
    return _PARSERS[ecosystem](text)


def sortkey(ecosystem, text):
    """The sort key of a version text of an ecosystem (see the module text)."""
    if not isinstance(ecosystem, str) or ecosystem not in _PARSERS or not isinstance(text, str) \
            or len(text) > LONGEST or not text.isascii():
        raise ValueError("not a %s version: %r" % (ecosystem, text))
    return _key(ecosystem, text)


def in_range(key, bounds):
    """Whether a version key is inside one (introduced, fixed) pair of keys; None is open."""
    introduced, fixed = bounds
    return (introduced is None or key >= introduced) and (fixed is None or key < fixed)


def in_ranges(key, ranges):
    """Whether a version key is inside any of the (introduced, fixed) pairs."""
    for bounds in ranges:
        if in_range(key, bounds):
            return True
    return False


# Plain-only helpers kept while the rest of the service moves to ecosystems.
def parse_version(text):
    """A plain version as a tuple. Raises ValueError."""
    return sortkey("plain", text)


def fmt_version(version):
    """(1, 10, 0) -> '1.10.0'."""
    return "%d.%d.%d" % version
