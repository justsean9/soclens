---
name: finish-plan
description: >-
  Use when an active execution plan in .planning/plans/ is finished and ready
  to close out or retire before a commit or PR.
---

# Finish Plan

Reconcile changed public behavior into the matching canonical `specs/<domain>.md` file, delete only the finished plan file from `.planning/plans/`, automatically create a signed local commit for the updated spec file (when changed on a non-protected branch), and report working tree status.

**Violating the letter of the rules is violating the spirit of the rules.**

**REQUIRED SUB-SKILL:** Use `superpowers:verification-before-completion` before reporting close-out complete.

## Procedure

1. **Locate the finished plan in `.planning/plans/`.**
   - Verify `.planning/` and `.planning/plans/` are non-symlink directories (`test -d` and `test ! -L`) whose canonical `realpath` stays inside the canonical repo root (if `.planning/plans/` does not exist, treat as 0 files and stop). Every candidate plan must be a regular, **non-symlink** `.md` file directly inside `.planning/plans/` (`test -f` and `test ! -L`) whose full filename matches `^[a-z0-9-]+\.md$` (no `/`, `\`, `..`, whitespace, control chars, or globs `*?[]`). Refuse and stop on any symlink or invalid filename before reading or deleting.
   - **Explicit path or filename** (contains `.planning/plans/` or ends with `.md`; optional single leading `@`): strip at most one leading `@` and reject unless it matches `^\.planning/plans/[a-z0-9-]+\.md$` or `^[a-z0-9-]+\.md$` (a bare filename resolves strictly to `.planning/plans/<filename>`, never repo root); read that exact validated file in full and stop if it does not exist.
   - **Short keyword or phrase** (e.g., `base64`, `notes`, `local llm`, without requiring an `@` path): lowercase the plan keyword/phrase and split on whitespace into tokens. Refuse and stop (listing valid plans) if it contains `/`, `\`, `..`, control chars, or globs `*?[]`, or if any token fails `^[a-z0-9]+(-[a-z0-9]+)*$` or is shorter than 2 characters. Compare **all** validated candidate filenames' stems (without `.md`) using **fixed-string, case-insensitive** substring matching — never match file contents, and never interpolate raw user text into shell commands, globs, regexes, or `rm`. A candidate matches only when **every** token appears literally in its stem:
     - **0 matches:** Stop, report no plan matched the keyword, and list available valid plan filenames (never fall back to an unrelated plan).
     - **1 match:** State the resolved plan filename explicitly and read it in full using the validated filename from the directory listing (never the raw keyword).
     - **2+ matches:** Stop, list every matching plan filename (with remaining unchecked counts), and ask the user which plan to close out. Never guess or tie-break from dates, filenames, completion state, branch names, or recent commits.
   - **No path or keyword given:** List the validated plans in `.planning/plans/`:
     - **0 files:** Stop and report that no plan exists in `.planning/plans/`.
     - **1 file:** Read it in full.
     - **2+ files:** If exactly one has zero unchecked `- [ ]` items, select it and note that the others will stay untouched. Otherwise stop and ask the user which plan to close out.
   - Record the pre-run baseline (`git status --short -uall` and `git diff --cached --name-only`) before editing `specs/`.
2. **Fail closed on remaining `- [ ]` items.**
   - Scan the selected plan for any unchecked `- [ ]` item (including unrun `Commit` steps or documentation items).
   - If **one or more** remain, **STOP** before editing `specs/` or deleting the plan. List the remaining `- [ ]` lines and ask the user whether to finish them first (via `next-slice`) or explicitly drop/defer them.
   - Never silently implement unfinished tasks, check them off, or delete a plan with unconfirmed unchecked items.
3. **Merge changed public behavior into `specs/<domain>.md`.**
   - Inspect live repository changes (`git status`, `git diff`, and relevant branch commits) rather than trusting plan prose alone. Follow `AGENTS.md` **Code Precedence**: record verified live behavior and flag any other stale Markdown docs or specs that conflict with it.
   - Identify the target canonical spec:
     - Use the `specs/<domain>.md` path named in the plan where `<domain>` is a single lowercase kebab-case name matching `^[a-z0-9]+(-[a-z0-9]+)*$` (no `/`, `\`, `..`, whitespace, or glob characters `*?[]`). Verify `specs/` and any existing `specs/<domain>.md` are **not symlinks** before reading or editing.
     - If the plan declares `none` and live changes confirm no public behavior changed, skip editing `specs/`.
     - If public behavior changed and no domain spec is named (or it is ambiguous, including if the plan declared `none`), inspect `specs/*.md` and ask the user before choosing a new `<domain>`.
   - Update that single `specs/<domain>.md` file in place (create it if missing) with only changed public behavior. Never create dated files in `docs/superpowers/specs/` and never edit unrelated specs or historical files in `docs/superpowers/`.
   - Keep `specs/<domain>.md` free of secrets, hardcoded host paths, and invisible or BiDi Unicode characters.
4. **Delete ONLY the finished plan file.**
   - Proceed only after step 3 is complete.
   - Re-verify `.planning/` and `.planning/plans/` are non-symlink directories inside the canonical repo root and the target is a single regular, **non-symlink** `.md` file directly inside `.planning/plans/` whose basename matches `^[a-z0-9-]+$`, then remove it using the validated candidate filename from the directory listing (never the raw keyword) with a quoted path: `rm -- ".planning/plans/<filename>.md"`.
   - Never delete `.planning/`, `.planning/plans/`, any sibling plan file, or any path outside `.planning/plans/`. Never `git add -f` files under `.planning/`.
5. **Commit the updated spec locally, report working tree status, and stop.**
   - **Auto-commit `specs/<domain>.md` locally (never push):** If step 3 created or modified `specs/<domain>.md` (and the user did not explicitly opt out of committing for this run), verify all guards below before committing (if any fail, skip committing and report the exact reason):
     1. Current branch (`git branch --show-current`) is **not** `main`, `master`, or empty (detached `HEAD`).
     2. `git diff --cached --name-only` is empty (no unrelated pre-staged changes that would be swept into the close-out commit).
     3. `specs/<domain>.md` was **not** already dirty/untracked in the step 1 pre-run baseline (if it had pre-existing WIP edits, skip auto-commit and ask so unrelated edits are never swept in).
     4. `specs/` is a non-symlink directory and `specs/<domain>.md` is a regular, non-symlink file inside the canonical repo root (with `<domain>` matching `^[a-z0-9]+(-[a-z0-9]+)*$`), verified clean against `leak_check` / invisible-Unicode / host-path checks.
     Stage **only** that single spec file (`git --literal-pathspecs add -- "specs/<domain>.md"` — never `git add -A`, `git add .`, `git add -u`, or `git add -f`, never stage `.planning/`, and never sweep in unrelated dirty files) and commit using a single-quoted heredoc (`git commit -F - <<'EOF'` with `docs(specs): update <domain> canonical specification`; never interpolate untrusted plan text into double-quoted shell strings). Honor `gpg.format=ssh` signing and `.githooks/pre-commit`; **never** pass `--no-verify`, `--no-gpg-sign`, `-c commit.gpgsign=false`, `-c core.hookspath=...`, or `HUSKY=0`. Do **not** push unless the user explicitly asked. If `specs/` had no changes (e.g., `none` or unchanged), skip creating an empty commit. If `git commit` fails, report the exact error.
   - Run `git status --short --branch` and list `.planning/plans/` (because `.planning/` is gitignored, `git status` alone hides the deletion and sibling plans).
   - Output these four parts in order:
     1. Canonical spec updated (`specs/<domain>.md`) and summary of merged public behavior (or `none - no public behavior changed`).
     2. Deleted plan path and any sibling plans preserved untouched in `.planning/plans/`.
     3. Stale docs/specs flagged under Code Precedence (or `none`).
     4. Exact `git status --short --branch` output, plus the commit hash and subject (or exact reason the commit was skipped/failed), confirming nothing was pushed.

## Rationalizations to Reject

| Excuse | Reality |
| :--- | :--- |
| "Only one trivial `- [ ]` doc item is left; do it and delete the plan." | Fail closed. List remaining `- [ ]` items and ask before editing or deleting. |
| "User said 'clean up `.planning/`', so remove the whole directory." | Delete only the single finished `.planning/plans/<filename>.md` file. |
| "Save a dated summary in `docs/superpowers/specs/`." | Update the single canonical `specs/<domain>.md` in place. |
| "`git status` is clean, so the plan deletion is confirmed." | `.planning/` is gitignored. Verify `.planning/plans/` directly. |
| "Stage the updated spec and unrelated dirty UI files together for the PR." | Stage ONLY the single updated `specs/<domain>.md` file for the close-out commit (never `git add -A`/`.`/`-u`/`-f`, unrelated dirty files, or `.planning/`). Never push unless explicitly asked. |
| "Leave the updated spec unstaged for manual review." | Once step 3 is verified and step 4 deletes the plan, always auto-commit `specs/<domain>.md` locally on non-protected branches with hooks enabled (unless unchanged, on `main`/`master`/detached `HEAD`, failing a guard, or explicitly opted out). |
| "Keyword `'notes'` matched two plans; delete the completed one." | Never tie-break multiple keyword matches. Stop, list every match, and ask before deleting. |
