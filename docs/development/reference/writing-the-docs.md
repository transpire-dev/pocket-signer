# Writing the docs

The documentation site (`docs/`, built with Zensical and published on Read the
Docs) sorts its pages twice: by reader, then by [Diátaxis](https://diataxis.fr)
form.

## Who is it for?

Ask this before anything else: is the page for someone **using** Pocket Signer,
or for someone **changing** it?

| Reader | Tab on the site | Lives in, under each half |
|---|---|---|
| Using Pocket Signer: installing, pairing, minting certs, signing SSH/Git, push & recovery | Using Pocket Signer | `docs/tutorials/` (when present), `docs/how-to/`, `docs/reference/`, `docs/explanation/` |
| Changing Pocket Signer: Go/Swift builds, simulator, inspection extensions, docs, releases | Developing Pocket Signer | `docs/development/how-to/`, `docs/development/reference/`, `docs/development/explanation/` |

- A user's page never links to a page under `docs/development/`. A developer's
  page may link to a user's page.
- A page both readers need is one file under the using half's folders, listed
  in both groups of `nav` in `zensical.toml`. Don't copy it.
- If a user's page grows a section only a developer needs (for example,
  building from source or self-building the iOS app for direct APNs), move that
  section to a page under `docs/development/`.

Then, within each half, every page serves exactly one of four needs. A page
that mixes them serves none well.

## The four forms

| Form | Answers | Reader's situation | Lives in, under each half |
|---|---|---|---|
| Tutorial | "Teach me to…" | learning, guided, safe | `tutorials/` (only when a real tutorial exists) |
| How-to | "How do I…?" | working, has a goal | `how-to/` |
| Reference | "What is…?" | working, needs a fact | `reference/` |
| Explanation | "Why…?" | studying, wants understanding | `explanation/` |

Do not create an empty Tutorials section; add one only when a real end-to-end
guided tutorial exists.

## Which form is it?

Ask two questions of any page, paragraph, or sentence:

1. Does it inform **action** (doing) or **cognition** (thinking)?
2. Does it serve the reader's **study** (gaining skill) or **work**
   (applying skill)?

Action and study make a **tutorial**; action and work, a **how-to**; cognition
and work, **reference**; cognition and study, **explanation**.

## Each form's rules

- **Tutorial:** a safe, linear, end-to-end lesson with one clear path and a
  visible first win. Don't branch into every platform option or deep security
  theory; link to how-to guides and explanation for those.
- **How-to:** the title starts "How to …". Write from the reader's goal, not
  the machinery's steps. Use conditional imperatives: "If you want X, do Y."
  Leave out teaching; link to the explanation instead.
- **Reference:** austere, neutral facts, structured like the thing it
  describes: commands, flags, defaults, algorithms, compatibility matrices,
  config files, webhook payloads. No instructions and no opinion.
- **Explanation:** readable away from the keyboard. Discuss why: context,
  alternatives, trade-offs (e.g., iPhone vs. YubiKey, Secure Enclave vs.
  Keychain, short-lived certs vs. static `authorized_keys`, `tailcat` and DERP
  relays). No step sequences; link to the how-to.

## House rules

- **The site is canonical.** `README.md` and `ios/README.md` orient readers and
  link here. More than a screenful of documentation in a README belongs in a
  site page.
- **Verify against the code.** Check CLI flags, config keys, webhook formats,
  and iOS/OpenSSH behavior against the Go and Swift source rather than guessing.
- **Design records are an archive.** Specs under `docs/superpowers/specs/` and
  historical notes in `docs/design.md` describe the system on their date. Never
  update an archive record to match new code; update living pages instead.
  Exclude `superpowers/` and `design.md` in `zensical.toml` (`exclude_docs`) so
  archive pages stay out of published search.
- **Plans live only while their branch is open.** Commit implementation plans
  under `docs/superpowers/plans/` while the branch is open and delete them once
  the branch merges.
- **New pages need a nav entry.** Add every living page to `nav` in
  `zensical.toml` under its reader's group, and verify locally before
  committing:

```bash
uv run --python 3.14 --with-requirements docs/requirements.txt python -m zensical build --clean --strict
python3 scripts/check-docs.py
```

- **Diagrams change with the design.** Update SVGs in `docs/images/` in the
  same commit as the design or wording change they illustrate.
