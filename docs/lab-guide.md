# Lab guide: contain the blast radius (45 minutes)

Audience: cybersecurity and AI security students. You need Python 3.10+
and this repository. Nothing here touches a real agent.

## Part 1, audit (10 min)
Run the auditor on all three samples. Record score, grade and the
weakest layer for each. Which single failed control in the mixed agent
would you fix first, and why?

## Part 2, argue (10 min)
In pairs, defend opposite answers: shell access (TL-01, weight 7)
versus immutable backups (FS-04, weight 5). One prevents the act, the
other guarantees recovery. Which matters more when the agent is already
hijacked?

## Part 3, fix one layer at a time (15 min)
Copy `examples/sample-mixed.json`. Fix only the network layer and
re-score. Then fix approvals. Then tools. Note how the grade moves and
which fixes were configuration changes versus design changes.

## Part 4, break your own design (10 min)
Write a config for an agent you actually use or plan to build. Score
it honestly, missing fields included. List the three fixes that buy
the most score per hour of work.

## Debrief questions
- Why does a missing field fail instead of being skipped?
- Which layer would a ransomware operator attack first, and does the
  weighting agree with you?
- What can this auditor never tell you about a live deployment?
