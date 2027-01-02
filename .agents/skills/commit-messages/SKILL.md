---
name: commit-messages
description:
  Use when writing or amending a git commit message in this repo, or when
  reviewing one. Carries the subject-line prefix rules and body structure this
  repo uses — subsystem-first, never Conventional Commits.
---

# Commit messages

Write subjects as `subsystem: imperative summary`. Never use Conventional
Commits (`feat:`, `fix:`, `chore:`, `type(scope):`, `type!:`).

Optimize for someone scanning `git log --oneline` and for a future reader
reading the body months later.

## Subject line

- Prefix with the changed subsystem and a colon, then an imperative verb:
  `inspect: reject trailing bytes in cert payloads`. Check recent prefixes for
  the files you touched with `git log --oneline -n 10 <files>` — common
  prefixes here include `agent`, `cert`, `cbridge`, `ci`, `cli`, `crypto`,
  `docs`, `inspect`, `ios`, `push`, `release`, `scripts`, `signer`,
  `transport`.
- Aim for ~50–72 characters where practical; never end with a period.
- Lowercase the first word after the prefix unless it is a proper noun,
  acronym (`HTTP`, `SPDX`, `SSH`, `APNs`, `UI`), or code identifier.
- Use imperative mood ("add", "fix", "drop") — finishing "when applied, this
  change will ...".

## Body and trailers

- Separate the body from the subject with a blank line; wrap prose near 72
  columns (leave long URLs unwrapped).
- State the problem in present tense and explain why this change is the right
  fix; leave "how" to the diff.
- Trivial changes can be subject-only.
- Keep trailers (`Assisted-by: <harness>`, `Fixes:`, `Refs:`) after a final
  blank line. Do not add AI `Co-Authored-By:` trailers.
