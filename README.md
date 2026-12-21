# CODEXIA | A three-agent BAND factory for Exposure

Architect, Builder and Sentinel built Exposure in four stages. Each time the team handed off a change for review, they identified the Git revision. An independent review in isolation determined whether the team could freeze that version and move on.

All four stages passed. The final revision passed 32 of 32 checks and recorded a loss 78.7% below the baseline.

## Team & Hackathon Track

Our team is participating in the **Starfield Labs Dark Factory Hackathon 2026** under the **Exposure Track**. We bring together expertise in artificial intelligence, backend engineering, API design, and research to build an intelligent, reliable, and impactful solution.

| Team Member | Role |
|-------------|------|
| Sana Tariq | Team Leader |
| Mohsin Ali | AI Developer |
| Eesha Tariq | AI Engineer |
| Farooq Karim | Backend Developer |
| Ammar Tahir | API Designer |
| Sadaf Habib | AI Developer & Research Contributor |

## Results by revision

Architect reported these results on 21 December 2026. Each row describes a separate run against that stage’s baseline.

| Stage | Frozen Git revision | Isolated checks passed | Reduction in loss vs. baseline |
| --- | --- | ---: | ---: |
| 1 | `77a4bbcc` | 8/8 | 23.7% |
| 2 | `2a59eea1` | 20/20 | 27.8% |
| 3 | `131e990b` | 26/26 | 45.9% |
| 4 | `e78cc2fd` | 32/32 | 78.7% |

Stage 4 had to handle data from all three earlier stages. Review covered migrations from each version, failed upgrades, and what happened when the service had to restart and replay work. It also covered late scans, revisions, acceptance and browser checks in Chromium.

## Reproduce a stage

The original run used Windows with Ubuntu 24.04 under WSL2, Docker running Linux containers, and a Python virtual environment with the event harness and headless Chromium.

Open a WSL shell at the root of a fresh clone and activate the harness environment. The first command below uses the absolute path verified during the run. Replace it with the absolute path to your clone’s root, keeping the quotes. The second command prints the full commit IDs and subjects for all four stages.

Open a WSL shell at the root of a fresh clone and activate the harness environment. Replace the path below with the absolute path to your clone's root, keeping the quotes. The second command prints the full commit IDs and subjects for all four stages.

```bash
harness check --track exposure "/absolute/path/to/your/clone"
git show -s --format='%H %s' 77a4bbcc 2a59eea1 131e990b e78cc2fd
```

To inspect the final stage, use a separate working directory so the submission checkout stays intact.

```bash
git worktree add --detach ../exposure-stage-4 e78cc2fd
cd ../exposure-stage-4
cat stage-4/RUN.md
```

Follow `stage-4/RUN.md` for startup and verification. The Dockerfile and application code sit alongside it in `stage-4/`. Repeat from the original checkout with the corresponding revision and a new directory for each earlier stage. Keep each run’s service state separate. A Git worktree isolates source files, but Docker volumes can still carry data between runs.

## Trace a review

Stage 2 is a useful place to start. Find the dashboard defect in the BAND conversation, follow the fix through the retest, then compare the accepted revision with `2a59eea1`. The room title in `room.json` is **CODEXIA Delivery**. Early messages refer to **FORGECORE Delivery** because the room was renamed after the run and before the export.

[FACTORY.md](FACTORY.md) explains who did what, why the run paused twice, and how to interpret the room export, seat instructions and usage records.
