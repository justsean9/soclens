---
name: finish-plan
description: >-
  Use when an active execution plan in .planning/plans/ is finished and ready
  to close out or retire before a commit or PR.
---

# Finish Plan

Reconcile changed public behavior into the matching canonical `specs/<domain>.md` file, delete only the finished plan file from `.planning/plans/`, and report working tree status.

**Violating the letter of the rules is violating the spirit of the rules.**

**REQUIRED SUB-SKILL:** Use `superpowers:verification-before-completion` before reporting close-out complete.

## Procedure

1. **Locate the finished plan in `.planning/plans/`.**
   - Every candidate plan must be a regular, **non-symlink** `.md` file directly inside `.planning/plans/` (check `test -f` and `test ! -L`) whose basename matches `[a-z0-9-]+` (no `/`, `\`, `..`, whitespace, or glob characters `*?[]`). Refuse and stop on any symlink or invalid filename before reading or deleting.
   - If the user named a plan file matching those rules, read it in full; stop if it does not exist.
   - Otherwise list `.planning/plans/*.md`:
     - **0 files:** Stop and report that no plan exists in `.planning/plans/`.
     - **1 file:** Read it in full.
     - **2+ files:** If exactly one has zero unchecked `- [ ]` items, select it and note that the others will stay untouched. Otherwise stop and ask the user which plan to close out.
2. **Fail closed on remaining `- [ ]` items.**
   - Scan the selected plan for any unchecked `- [ ]` item (including unrun `Commit` steps or documentation items).
   - If **one or more** remain, **STOP** before editing `specs/` or deleting the plan. List the remaining `- [ ]` lines and ask the user whether to finish them first (via `next-slice`) or explicitly drop/defer them.
   - Never silently implement unfinished tasks, check them off, or delete a plan with unconfirmed unchecked items.
3. **Merge changed public behavior into `specs/<domain>.md`.**
   - Inspect live repository changes (`git status`, `git diff`, and relevant branch commits) rather than trusting plan prose alone. Follow `AGENTS.md` **Code Precedence**: record verified live behavior and flag any other stale Markdown docs or specs that conflict with it.
   - Identify the target canonical spec:
     - Use the `specs/<domain>.md` path named in the plan where `<domain>` is a single lowercase kebab-case name matching `[a-z0-9-]+` (no `/`, `\`, `..`, whitespace, or glob characters `*?[]`). Verify `specs/` and any existing `specs/<domain>.md` are **not symlinks** before reading or editing.
     - If the plan declares `none` and live changes confirm no public behavior changed, skip editing `specs/`.
     - If public behavior changed and no domain spec is named (or it is ambiguous, including if the plan declared `none`), inspect `specs/*.md` and ask the user before choosing a new `<domain>`.
   - Update that single `specs/<domain>.md` file in place (create it if missing) with only changed public behavior. Never create dated files in `docs/superpowers/specs/` and never edit unrelated specs or historical files in `docs/superpowers/`.
   - Keep `specs/<domain>.md` free of secrets, hardcoded host paths, and invisible or BiDi Unicode characters.
4. **Delete ONLY the finished plan file.**
   - Proceed only after step 3 is complete.
   - Re-verify the target is a single regular, **non-symlink** `.md` file directly inside `.planning/plans/` whose basename matches `[a-z0-9-]+`, then remove it with a quoted path: `rm -- ".planning/plans/<filename>.md"`.
   - Never delete `.planning/`, `.planning/plans/`, any sibling plan file, or any path outside `.planning/plans/`. Never `git add -f` files under `.planning/`.
5. **Report working tree status and stop.**
   - Run `git status --short --branch` and list `.planning/plans/` (because `.planning/` is gitignored, `git status` alone hides the deletion and sibling plans).
   - Do not stage, commit, or push unless the user explicitly asked.
   - Output these four parts in order:
     1. Canonical spec updated (`specs/<domain>.md`) and summary of merged public behavior (or `none - no public behavior changed`).
     2. Deleted plan path and any sibling plans preserved untouched in `.planning/plans/`.
     3. Stale docs/specs flagged under Code Precedence (or `none`).
     4. Exact `git status --short --branch` output, confirming whether anything was staged, committed, or pushed.

## Rationalizations to Reject

| Excuse | Reality |
| :--- | :--- |
| "Only one trivial `- [ ]` doc item is left; do it and delete the plan." | Fail closed. List remaining `- [ ]` items and ask before editing or deleting. |
| "User said 'clean up `.planning/`', so remove the whole directory." | Delete only the single finished `.planning/plans/<filename>.md` file. |
| "Save a dated summary in `docs/superpowers/specs/`." | Update the single canonical `specs/<domain>.md` in place. |
| "`git status` is clean, so the plan deletion is confirmed." | `.planning/` is gitignored. Verify `.planning/plans/` directly. |
| "Stage the updated spec and UI files for the PR." | Leave staging, committing, and pushing alone unless explicitly asked. |
