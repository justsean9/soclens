---
trigger: always_on
description: "Override Superpowers plan and spec output paths"
---

# Superpowers Spec and Plan Output Paths

This rule overrides the default output paths built into `superpowers:brainstorming`, `superpowers:writing-plans`, and any downstream skill that links to them.

| Artifact | Required Path | Do Not Use | Git Tracking |
| :--- | :--- | :--- | :--- |
| Disposable execution plans | `.planning/plans/YYYY-MM-DD-<topic>.md` | `docs/superpowers/plans/` | Gitignored (never `git add -f`) |
| Canonical domain specs | `specs/<domain>.md` (one file per domain, updated in place) | Dated files in `docs/superpowers/specs/` | Tracked in Git |

## Rules

1. **Execution plans:** `superpowers:brainstorming` and `superpowers:writing-plans` MUST save disposable execution plans to `.planning/plans/YYYY-MM-DD-<topic>.md` instead of `docs/superpowers/plans/`. Include the matching `specs/<domain>.md` path (or `none` if there is no public behavior change) in the plan header, and track work with unchecked `- [ ]` items for `next-slice` and `finish-plan`. Do not commit files under `.planning/` or bypass `.gitignore`.
2. **Canonical domain specs:** `superpowers:brainstorming` and `superpowers:writing-plans` MUST write or update one canonical domain spec at `specs/<domain>.md` instead of creating dated files in `docs/superpowers/specs/`. Create `specs/<domain>.md` if it does not exist yet; otherwise update it in place. **Exception for `plan-feature`:** When `superpowers:brainstorming` is invoked inside `.agents/skills/plan-feature`, do NOT create or modify `specs/<domain>.md` during planning — record the target `specs/<domain>.md` path (or `none`) in the plan header only, and defer reconciling it to `finish-plan`.
3. **Path hygiene & legacy files:** Keep `<domain>` and `<topic>` as single lowercase kebab-case path segments (no `..` or nested directories). Never write new files under `docs/superpowers/`; leave existing historical files there untouched unless the user explicitly asks to migrate or remove them.
4. **Handoff links:** When `superpowers:writing-plans` finishes, link the actual `.planning/plans/YYYY-MM-DD-<topic>.md` path in its handoff message. Canonical `specs/<domain>.md` updates are committed normally; disposable plans in `.planning/plans/` are removed by `finish-plan` once complete.
