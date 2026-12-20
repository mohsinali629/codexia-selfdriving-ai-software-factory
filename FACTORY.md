# How we built Exposure

I’m Mohsin Ali. I set up the workspace, configured the three BAND Desktop seats, sent the assignment, watched the run and collected the evidence. The agents wrote all the graded code. I didn’t write or edit any of it.

I sent the assignment once. Later, when the workspace ran out of credits, I had to ask the team to continue on two separate occasions. Both messages are quoted below.

## The three seats

| Seat | Responsibility during the run |
| --- | --- |
| Architect | Received the assignment, coordinated the handoffs and reported which revisions the team had accepted. |
| Builder | Implemented changes and addressed defects raised in review. |
| Sentinel | Checked candidate revisions independently in isolation and reported the verdict. |

Each seat had a different general mandate. All three used the Codex harness with `gpt-6.3-astra` at medium effort. I authorized **Full access** and **Never ask**. The written mandates limited the work to the hackathon workspace.

BAND ran on a Windows PC. We used Ubuntu 24.04 under WSL2, Linux containers in Docker, and a virtual environment for the harness and headless Chromium.

## What we rehearsed

Before the official run, we used trial seats in a separate room and repository. The first toy stage passed all eight isolated checks. A PC outage interrupted the second toy stage. I decided to save credits by leaving it unfinished. I used the rest of the rehearsal to test the room export, usage collection and submission layout. On that practice layout, `harness check` exited with code 0.

The rehearsal and the official run both had an 8/8 result. The one in the [results table](README.md#results-by-revision) belongs to the official revision `77a4bbcc`.

## How a change made it through review

The Git revision tied a direct mention in BAND to the code Sentinel reviewed. When a check failed, the team could go back to the change, fix it and request another review. The team froze a stage only after an independent pass.

The Stage 2 dashboard defect is a good example. In the room export, start with the report of the defect. Follow the handoff to the fix and look for Sentinel’s retest verdict. The accepted version was `2a59eea1`, which passed all 20 checks. That sequence explains more about the review than the final score alone.

## What happened during the run

All times are approximate and in Pakistan Standard Time (UTC+5).

### 20 December 2026

At **11:52**, I sent the official assignment to Architect in **FORGECORE Delivery**. At **12:29–12:30**, the workspace ran out of credits and the team went idle.

Credits reset at **15:40**. The agents stayed idle. I tried BAND’s resume controls and restarted Architect, but neither got the team moving again.

At **20:17**, I authorized and sent the first follow-up.

> Credits have reset. Continue the assignment from where the team stopped.

The team resumed and froze Stages 1, 2 and 3 after independent checks. At **20:37–20:38**, credits ran out again during Stage 4. The PC and BAND were offline overnight. No agent work took place during that gap.

### 21 December 2026

At **01:21**, I confirmed that credits were available again, then authorized and sent the same message again.

> Credits have reset. Continue the assignment from where the team stopped.

Neither message included a hint, a design decision or a proposed fix.

At **01:31**, Architect reported that all four stages were accepted and frozen. The working tree was clean, there were no reported blockers, and nothing had been pushed. The final revision was `e78cc2fd`.

At **01:37**, I renamed FORGECORE to **CODEXIA**. The room is now **CODEXIA Delivery**. The rename left the work and conversation history unchanged.

About **13 hours and 39 minutes** elapsed between dispatch and the final report. That includes both credit interruptions and the time the PC was offline. It would overstate the agents’ working time to count the entire interval.

## Evidence and usage

I reviewed the full BAND export for private information. The scan found no credentials, and I preserved `room.json` byte for byte. It includes the direct mentions, revision IDs, review verdicts and both requests to continue. The exact instructions for each seat are in `mandates/`.

I generated `usage.json` on Windows, where Codex stores its logs in my user profile. It counted exactly the three judged sessions. No trial session appeared in the count, and I didn’t exclude any sessions.

| Token category | Count |
| --- | ---: |
| Input | 1,460,105 |
| Cache read | 69,673,451 |
| Output | 118,039 |

**Cost is unavailable.** The harness price table has no entry for `gpt-6.3-astra`, so I couldn’t calculate a dollar amount from these counts. Band's room header displayed $44.82 at the end of the run; this is the platform's display figure, not a measured model cost.
