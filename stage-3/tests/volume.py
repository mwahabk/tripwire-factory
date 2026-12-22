"""Play world_1 quarters against a running service over HTTP; report loss and slowest request.

usage (needs httpx): python volume.py BASE_URL [--large] [--seeds 0-2]"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.environ.get("WORLD_DIR",
                                  "/mnt/c/df/starfield-buildathon-2026/challenges/exposure/test"))
import world_1  # noqa: E402
import world_3  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--large", action="store_true")
    ap.add_argument("--seeds", default="0-2")
    ap.add_argument("--profile", default="standard")
    args = ap.parse_args()
    lo, _, hi = args.seeds.partition("-")
    for seed in range(int(lo), int(hi or lo) + 1):
        quarter = world_3.make_quarter(seed, profile=args.profile, **(world_3.largest(args.profile) if args.large else {}))
        http = world_3.Http(args.url)
        started = time.time()
        played = world_3.World(quarter, http)
        played.play()
        world_3.audit(played)
        print("seed %d loss %d days %d calls %d slowest %.3fs total %.1fs" % (
            seed, played.result.loss, played.result.days, http.calls, http.slowest,
            time.time() - started), flush=True)


if __name__ == "__main__":
    main()
