---
name: writing-docs
description:
  Use before writing or editing documentation in this repo (docs/ or READMEs).
  Carries the reader question, the Diátaxis compass, per-form rules, archive
  boundaries, and build checks from docs/development/reference/writing-the-docs.md.
---

# Writing documentation

Documentation under `docs/` follows [Diátaxis](https://diataxis.fr) and builds
into the Read the Docs site via Zensical (`zensical build --clean --strict`).
Full human rules live in `docs/development/reference/writing-the-docs.md`.

## Who is it for?

Ask this first. A page for someone **using** Pocket Signer lives in
`docs/how-to/`, `docs/reference/`, or `docs/explanation/`. A page for someone
**changing** it (code, iOS builds, inspection extensions, docs, releases) lives
in the same folders under `docs/development/`.

- A using page never links into `docs/development/`.
- A developing page may link to a using page.
- A page both readers need is one file under the using half's folders, listed
  in both `nav` groups in `zensical.toml`. Do not copy it.

## Then classify

Ask two questions about the page or section:

1. Does it inform **action** (doing) or **cognition** (thinking)?
2. Does it serve **study** (acquiring skill) or **work** (applying skill)?

| Answer | Form | Location, in the reader's half |
|---|---|---|
| action + study | Tutorial | `tutorials/` (only add when a real tutorial exists) |
| action + work | How-to | `how-to/` |
| cognition + work | Reference | `reference/` |
| cognition + study | Explanation | `explanation/` |

## Per-form checks

- **Tutorial:** guided, safe, start-to-finish learning path with a concrete
  visible outcome (e.g., first pair and first login). Explain only what the
  learner needs at that moment; link to explanation for depth.
- **How-to:** title starts "How to …". Write from the reader's goal with
  conditional imperatives ("If you want X, do Y"). Link to explanation instead
  of teaching inline.
- **Reference:** austere, neutral facts mirroring the code (commands, flags,
  algorithms, config schemas, webhook payloads, files). Keep out opinions and
  step-by-step tutorials.
- **Explanation:** readable away from the keyboard; covers why, context,
  alternatives, and trade-offs (e.g., Secure Enclave vs. Keychain, YubiKey
  trade-offs, short-lived certs, `tailcat` / DERP). Link to how-to guides for
  procedures.

## House rules

- **The site is canonical.** Keep `README.md` and `ios/README.md` concise and
  link into the docs site. More than a screenful of documentation in a README
  belongs in a site page.
- **Never invent technical details.** Verify exact CLI flags, config keys,
  webhook schemas, and OpenSSH/iOS constraints directly from the Go and Swift
  source before documenting them.
- **Design records are dated archives.** Never edit existing files in
  `docs/superpowers/specs/` or `docs/design.md` to match new code; update
  living pages instead. Keep `superpowers/` and `design.md` excluded in
  `zensical.toml` (`exclude_docs`).
- **Plans live only on open branches.** Commit plans under
  `docs/superpowers/plans/` while the branch is open and drop them once merged.
- **Nav and verification.** Add every new living page to its reader's group of
  `nav` in `zensical.toml`, update diagrams in the same commit as the change
  they illustrate, and run both `zensical build --clean --strict` and
  `python3 scripts/check-docs.py` before committing.
