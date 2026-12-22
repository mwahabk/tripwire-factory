"""Unit tests of the four version orders, from the spec text, and a differential check against
the simulator's own ordering when it is available."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app.versions import sortkey  # noqa: E402

WORLD = os.environ.get("WORLD_DIR", "/mnt/c/df/starfield-buildathon-2026/challenges/exposure/test")


def older(eco, a, b):
    return sortkey(eco, a) < sortkey(eco, b)


def same(eco, a, b):
    return sortkey(eco, a) == sortkey(eco, b)


class Orders(unittest.TestCase):
    def chain(self, eco, *texts):
        for lo, hi in zip(texts, texts[1:]):
            self.assertTrue(older(eco, lo, hi), (eco, lo, hi))
            self.assertFalse(older(eco, hi, lo), (eco, hi, lo))

    def test_plain(self):
        self.chain("plain", "0.0.0", "1.9.0", "1.10.0", "2.0.0", "999999999.0.0")

    def test_wren(self):
        self.chain("wren", "1.4.0-alpha", "1.4.0-alpha.beta", "1.4.0-alpha.1", "1.4.0-beta",
                   "1.4.0-beta.2", "1.4.0-beta.11", "1.4.0-rc.1", "1.4.0", "1.4.1")
        # spec: a numeric identifier is newer than an alphanumeric one
        self.chain("wren", "1.0.0-alpha", "1.0.0-1")
        self.assertTrue(same("wren", "1.4.0+exp.7", "1.4.0"))
        self.assertTrue(same("wren", "1.4.0-rc.2+exp.7", "1.4.0-rc.2+other"))
        self.assertFalse(same("wren", "1.4.0-rc.2", "1.4.0"))

    def test_heron(self):
        self.chain("heron", "1.4", "1.4.2", "2.0.dev0", "2.0a1", "2.0b1", "2.0rc1", "2.0",
                   "2.0.post3", "2.0.1", "1!0.3")
        self.assertTrue(same("heron", "2.0", "2.0.0"))
        self.assertTrue(same("heron", "0!2.0", "2"))
        self.assertTrue(older("heron", "2.0.dev9", "2.0a0"))

    def test_crane(self):
        self.chain("crane", "1.2", "1.2-3", "1.10+dfsg.1", "1:0.1")
        self.chain("crane", "2:0.9~rc1-1", "2:0.9-1", "2:0.9a")
        self.assertTrue(same("crane", "1.2", "1.2-0"))
        self.assertTrue(same("crane", "0:1.2", "1.2"))
        self.assertTrue(same("crane", "1.02", "1.2"))
        self.chain("crane", "1~", "1", "1a", "1.", "1+")

    def test_syntax(self):
        bad = {"plain": ["1.2", "01.0.0", "1.2.3.4", "", " 1.0.0", "1.0.0-rc"],
               "wren": ["1.0", "1.0.0-", "1.0.0-01", "1.0.0-a..b", "1.0.0+", "1.0.0-rc_1"],
               "heron": ["", "1.2.3.4.5.6", "1.0rc", "1.0.post", "1.0a1b2", "-1.0", "1!"],
               "crane": ["", "a1", "1.0-", "1:", "1:2:3", "1.0 1", "1.0-1-2", "1234567890"]}
        for eco, texts in bad.items():
            for text in texts:
                with self.assertRaises(ValueError, msg=(eco, text)):
                    sortkey(eco, text)
        for eco, text in (("plain", "1.0.0"), ("wren", "1.4.0-rc.2+exp.7"), ("heron", "2.0.dev0"),
                          ("crane", "1.0-"[:-1]), ("crane", "2:0.9~rc1-1"), ("crane", "007")):
            sortkey(eco, text)
        for eco in ("plain", "wren", "heron", "crane"):
            with self.assertRaises(ValueError):
                sortkey(eco, "1.0.0" + "0" * 60)         # over 64 characters
            with self.assertRaises(ValueError):
                sortkey(eco, "1.0.0\u00e9")
        with self.assertRaises(ValueError):
            sortkey("Wren", "1.0.0")
        with self.assertRaises(ValueError):
            sortkey("plain", ["1.0.0"])


class Differential(unittest.TestCase):
    def test_against_the_simulator(self):
        sys.path.insert(0, WORLD)
        try:
            import world_2 as w  # pylint: disable=import-outside-toplevel
        except ImportError:
            self.skipTest("world_2 not importable")
        rng = random.Random(7)

        def num():
            return str(rng.choice([0, 0, 1, 2, 9, 10, 11, 99, 123456789, 1234567890]))

        def pad():
            return rng.choice(["", "", "0", "00"]) + num()

        def ids():
            return ".".join(rng.choice(["alpha", "beta", "1", "2", "11", "01", "rc", "x-y", "A"])
                            for _ in range(rng.randint(1, 3)))

        def wren():
            return ".".join(num() for _ in range(3)) + rng.choice(["", "", "-" + ids()]) \
                + rng.choice(["", "", "+" + ids()])

        def heron():
            return rng.choice(["", "", num() + "!"]) + ".".join(num() for _ in range(rng.randint(1, 6))) \
                + rng.choice(["", "", "a" + num(), "b" + num(), "rc" + num(), ".post" + num(),
                              ".dev" + num(), "rc", ".post"])

        def crane():
            up = "".join(rng.choice([pad(), ".", "~", "+", "a", "rc", "dfsg", "Z"])
                         for _ in range(rng.randint(1, 5)))
            return rng.choice(["", "", num() + ":"]) + rng.choice(["", "1", "0"]) + up \
                + rng.choice(["", "", "-" + "".join(rng.choice([pad(), ".", "~", "+", "b"])
                                                   for _ in range(rng.randint(1, 3)))])

        makers = {"wren": wren, "heron": heron, "crane": crane}
        for eco, make in makers.items():
            texts = {make() for _ in range(4000)}
            good = []
            for text in texts:
                try:
                    theirs = w.order(eco, text)
                except ValueError:
                    with self.assertRaises(ValueError, msg=(eco, text)):
                        sortkey(eco, text)
                    continue
                good.append(text)
                sortkey(eco, text)
            for _ in range(20000):
                a, b = rng.choice(good), rng.choice(good)
                self.assertEqual((sortkey(eco, a) < sortkey(eco, b)), (w.order(eco, a) < w.order(eco, b)), (eco, a, b))
                self.assertEqual((sortkey(eco, a) == sortkey(eco, b)), (w.order(eco, a) == w.order(eco, b)), (eco, a, b))


if __name__ == "__main__":
    unittest.main()
