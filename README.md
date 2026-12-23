# Security triage environment (hackathon version)

> **New version: [LogKotwal](https://github.com/khurramrashidd/LogKotwal)**
> This project continues as **LogKotwal**, a complete rebuild by [Ibtidaa Tech](https://ibtidaatech.com): 13 attack kinds with innocent
> look-alikes, a new case for every seed, evidence and harm scoring, a benchmark with honest baselines, a leaderboard with hidden cases, and a
> practice site for people in English, Hindi and Urdu.
> **Try it: [logkotwal.onrender.com](https://logkotwal.onrender.com)** · Code: [github.com/khurramrashidd/LogKotwal](https://github.com/khurramrashidd/LogKotwal)
>
> This repository keeps the original hackathon code. New features go into LogKotwal.

An OpenEnv-style environment from April 2026. An agent reads batches of log entries at three levels (easy, medium, hard) and flags the attacking
addresses. `inference.py` runs a language model against it.

**Known limits, found later:** each level has one fixed answer, `reset` repeats the same logs, and the rule "flag every address that is not
normal" solves all three levels. Do not use its scores to compare agents.
