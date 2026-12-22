# Tripwire Factory

Four coding agents that build a service, then test whether their own checks can be trusted. Built for the Dark Factory Hackathon, December 2026.

- **Team:** Muhammad Wahab Khan
- **Track:** exposure
- **Stages completed:** 1, 2 and 3

## How to read this repository
| Path | What it is |
|---|---|
| `FACTORY.md` | How the factory works, what it caught, what it cost, how to stand it up |
| `mandates/` | Standing instructions, one file per seat |
| `room.json` | The room the seats worked in, as downloaded from BAND |
| `usage.json` | Tokens used, per model |
| `stage-1/`, `stage-2/`, `stage-3/` | One complete service per stage: source, `Dockerfile`, `RUN.md`, tests |

Everything under `stage-N/` was written by the seats in the room. The git history is theirs, unedited.

## Run it
```sh
cd stage-3
docker build -t exposure . && docker run --rm -e PORT=8080 -p 8080:8080 exposure
```
Then open `http://localhost:8080/dashboard`.
