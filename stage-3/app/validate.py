"""Input validation (spec sections 3, 4 and the bodies of each endpoint).

Every function raises ApiError(422, "validation_failed", ...) on bad input and returns the
cleaned value otherwise. Rules live here and nowhere else."""
import re

from .versions import ECOSYSTEMS, sortkey

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class ApiError(Exception):
    """An error response: status, code, message."""

    def __init__(self, status, code, message):
        Exception.__init__(self, message)
        self.status, self.code, self.message = status, code, message


def bad(message):
    """Raise the one validation error."""
    raise ApiError(422, "validation_failed", message)


def is_int(value):
    """An integer that is not a bool."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def obj(value, required, optional=()):
    """`value` is an object with every `required` key and no key outside both lists."""
    if not isinstance(value, dict):
        bad("an object is expected")
    for name in required:
        if name not in value:
            bad("missing field %s" % name)
    for name in value:
        if name not in required and name not in optional:
            bad("unknown field %s" % name)
    return value


def integer(value, name, low=None, high=None):
    """An integer within [low, high]."""
    if not is_int(value) or (low is not None and value < low) or \
            (high is not None and value > high):
        bad("%s is out of range" % name)
    return value


def day(value):
    """A day: an integer of 0 or more."""
    return integer(value, "day", 0)


def ident(value, name):
    """An id (team, deployment, advisory)."""
    if not isinstance(value, str) or not ID.fullmatch(value):
        bad("%s is not a valid id" % name)
    return value


def package_name(value):
    """A package name."""
    if not isinstance(value, str) or not NAME.fullmatch(value):
        bad("package is not a valid name")
    return value


def ecosystem(value):
    """An ecosystem name."""
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        bad("ecosystem must be one of %s" % ", ".join(ECOSYSTEMS))
    return value


def optional_ecosystem(body):
    """The ecosystem of a request body, `plain` when it names none."""
    return ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"


def version(value, eco, name="version"):
    """A version text of an ecosystem, returned as its sort key."""
    try:
        return sortkey(eco, value)
    except ValueError:
        bad("%s is not a %s version" % (name, eco))
    return None


def windows(value):
    """A non-empty list of distinct integers from 0 to 6."""
    if not isinstance(value, list) or not value or not all(is_int(w) and 0 <= w <= 6
                                                           for w in value) \
            or len(set(value)) != len(value):
        bad("windows must be a non-empty list of distinct integers from 0 to 6")
    return list(value)


def criticality(value):
    """A criticality from 1 to 5."""
    return integer(value, "criticality", 1, 5)


def token_text(value):
    """A token: a non-empty string."""
    if not isinstance(value, str) or not value or len(value) > 1024:
        bad("token must be a non-empty string")
    return value


def ranges(value, eco):
    """1 to 10 ranges in an ecosystem; returns (texts, pairs of sort keys)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        bad("ranges must hold 1 to 10 ranges")
    texts, pairs = [], []
    for one in value:
        obj(one, ("introduced", "fixed"))
        lo = None if one["introduced"] is None else version(one["introduced"], eco, "introduced")
        hi = None if one["fixed"] is None else version(one["fixed"], eco, "fixed")
        if lo is not None and hi is not None and not lo < hi:
            bad("introduced must be older than fixed")
        texts.append({"introduced": one["introduced"], "fixed": one["fixed"]})
        pairs.append((lo, hi))
    return texts, pairs


def key_header(value):
    """The Idempotency-Key header."""
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        bad("Idempotency-Key must be 1 to 200 characters")
    return value


def requires(value, eco, own):
    """The `requires` of a release: up to 10 {package, range}; returns (texts, pairs) where
    pairs are (package name, (introduced key, fixed key))."""
    if not isinstance(value, list) or len(value) > 10:
        bad("requires must be a list of at most 10 requirements")
    texts, pairs, seen = [], [], set()
    for one in value:
        obj(one, ("package", "range"))
        name = package_name(one["package"])
        if name == own or name in seen:
            bad("a release cannot require itself or one package twice")
        seen.add(name)
        range_texts, range_pairs = ranges([one["range"]], eco)
        texts.append({"package": name, "range": range_texts[0]})
        pairs.append((name, range_pairs[0]))
    return texts, pairs
