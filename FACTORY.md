# Tripwire Factory

Four coding agents that build a service, then test whether their own checks can be trusted.

## The idea
In cyber deception, defenders plant decoys to find out whether an intruder could move unseen. This factory turns that on its own quality checks. Before accepting work, the reviewer plants small, known faults in a throwaway copy and confirms its checks catch every one. A fault that slips through shows a blind spot, and the reviewer must explain it, and close it with a new probe where one can reach it. Planted faults never enter the shared repository.

## Seats
| Seat | Owns | May not | Effort |
|---|---|---|---|
| Lead | Numbered requirement ledger, handoffs, merges, final report | Write product code | medium |
| Builder | Service, storage, packaging, interface | Accept its own work | medium |
| Strategist | Decision logic, measured against a runnable baseline | Accept its own work | medium |
| Adversary | Independent probes, tripwires, ACCEPT or REJECT | Edit product code | high |

All four run Claude Code with `claude-sonnet-5-5`. Adversary gets the most reasoning effort because a missed fault costs more than a slow review.

## Flow
1. Lead turns the specification into a ledger. Every line has an owner.
2. Builder and Strategist work at the same time in separate git worktrees. Meanwhile Adversary writes probes from the specification, before seeing any code.
3. A handoff names an exact commit, the requirements, the commands run and their results, and what is still untested.
4. Adversary exports that commit into a clean directory, rebuilds it, runs its probes and then its tripwires.
5. Lead merges only an accepted commit. No amend, rebase or squash.

## Design choices
- **Probes before code.** A reviewer who reads the implementation first tends to test what it does, not what was asked.
- **Two implementers.** Getting the rules right and making good decisions are different jobs. Strategist experiments freely while Builder keeps the service correct.
- **The baseline stays runnable.** An improvement has to be a measurement.
- **One check at a time.** A lock in the check script stops parallel runs from overloading the laptop and failing on timing.
- **Least privilege.** The seats ran without the owner's email, calendar and document connectors, and with saved memory off, so nothing private or left over from practice could enter the run.

## Bad work it caught
**A crash in stage 1.** Adversary sent a version as a list instead of text. Commit `c996cd9` answered 500; the rule requires 422. Its report to Builder gave the exact request, the expected result and a likely cause. Builder reproduced it, found that a cached parser failed before the type check, and fixed it in `bc0ff0e` with regression tests across every route. Adversary then sent 610 wrongly typed requests to the new commit and got no server errors.

**A planner that was too slow.** Lead sent back a stage 1 planner whose worst case took 300-520 ms, because the limit is 1 second under load. Strategist brought it to about 130 ms in the container.

**A rejected stage 3.** Adversary rejected `a0b6969` although every functional probe passed: on its worst-case fleet a plan took 2.2 seconds, over the 1 second limit. It profiled the code and named the cause, repeated sorting inside the planner's main loop. Strategist rewrote that part in `1de6d14`. Adversary reran everything on the merged commit `95092cf`, measured 0.12-0.27 seconds, and accepted.

**Tripwires**
| Round | Planted | Caught | Missed |
|---|---|---|---|
| Stage 1, first look (`c996cd9`) | 3 | 3 | 0 |
| Stage 1, verdict (`bc0ff0e`) | 3 | 3 | 0 |
| Stage 2 verdict | 4 | 4 | 0 |
| Stage 3 verdict | 5 | 4 | 1 |

The stage 3 miss is worth explaining. Adversary disabled one requirement check in the service, but the planner enforces the same rule, so the fault could not show from outside. It read the shipped code and confirmed both checks are there. The tripwire showed exactly what our black-box probes cannot see.

## Results
| | Stage 1 | Stage 2 | Stage 3 |
|---|---|---|---|
| Harness check, no network | pass | pass | pass |
| Loss against the starting policy, unseen seeds | about 0.47 | about 0.40 | no baseline run |

The loss figures are Strategist's own. As a cross-check outside the run, four more unseen stage 2 quarters were replayed over HTTP against the finished service and the starting policy. The ratio was 0.33 to 0.49, with a mean of 0.38. For stage 3 we only have absolute losses, so we make no claim about its improvement.

## What failed while we developed the factory
We rehearsed on the toy track first. It exposed three problems:
- **A seat finished and told nobody.** Strategist committed its work and went idle, so Lead waited forever. Every mandate now says never to end a turn silently, and Lead sets a timer to chase overdue seats.
- **Lead summarised the specification.** Adversary reported that it only had the ledger to work from. Lead must now paste the full text into every handoff.
- **The repository started empty.** Two seats created unrelated histories. It now starts with one empty commit.

The second rehearsal ran from dispatch to final report with no human help.

## Cost and time
| | |
|---|---|
| Stages 1 and 2, dispatch to final report | 67 minutes |
| Stage 3, dispatch to final report | 31 minutes |
| Human messages in the submitted room | 2, one per dispatch |
| Tokens in `usage.json` | 129.4M cache read, 2.0M cache write, 0.69M output |
| Same tokens at list price | about $25 |

`usage.json` holds the six sessions the harness found, and some of them belong to the rehearsals. BAND's own meter showed $16.92 for the submitted room. The seats ran on a Claude Pro subscription, so there was no separate bill. The room also sat idle overnight between the two dispatches.

## Known gaps
- Fifty maximum-size plans requested at the same moment for different days can exceed 1 second. The simulated world asks for one plan a day.
- No long soak test, and no kill timed exactly between the journal write and the response. Kills under load recovered correctly.
- `RUN.md` in the later folders still carries the stage 1 heading. The command in it is correct.
- On a very large fleet where packages must move in lock-step, several daily plans are needed to close everything.
- The seats checked their isolated runs on this laptop with an empty Docker config, because its credential helper failed inside WSL.

## Stand it up yourself
1. In BAND Desktop create four local agents named Lead, Builder, Strategist and Adversary. Link each to its file in `mandates/` and pick the harness, model and effort written at the top.
2. The mandates address seats as `@mwahab.1611/<seat>`. Replace that prefix with your own.
3. Set permission mode to Auto, turn off saved memory and unneeded connectors, and start the result repository with one empty commit.
4. Put all four in a fresh room. Send Lead one message with the task, the specification paths, the repository, the check command and a stop time. Then leave it alone.
5. If a restarted seat goes red, detach it from its old room and open a new one.
