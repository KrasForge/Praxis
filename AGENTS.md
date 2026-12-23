# Repository operating contract

This file applies to the complete Praxis repository.

- Read `README.md`, `CONTRIBUTING.md`, and the relevant page under `openwiki/`
  before changing a runtime boundary.
- Run `mise run check` before declaring a change complete. A focused test is
  appropriate while iterating, but structural implementation alone is not
  acceptance evidence.
- Preserve dirty worktrees and existing user changes. Do not rewrite history,
  push, publish, deploy, restore, or delete persistent state unless explicitly
  authorized.
- Never commit credentials, provider tokens, private keys, recovery material,
  workload secrets, or real production data.
- Treat `.venv`, caches, coverage, build output, temporary workspaces, runtime
  databases, and generated qualification output as generated unless the release
  procedure explicitly names an artifact.
- Keep the kernel harness-independent and fail closed at authority, verification,
  effect, replay, and compatibility boundaries. Unknown wire fields remain an
  error unless a versioned compatibility decision changes that rule.

<!-- OPENWIKI:START -->

## OpenWiki

This repository has a generated `openwiki/` evidence index. It is optional just-in-time context, not required startup reading.

- Do not enumerate, preload, or search wikis at task start. Use retrieval when the user asks for it, when unfamiliar architecture or dependency behavior materially affects the task, or when source inspection leaves an important uncertainty. Stop once the question is grounded.
- When those conditions apply and OpenWiki retrieval tools are available, use `openwiki_search` for just-in-time context and `openwiki_read` for the relevant complete sections. If search returns `workspace_required`, ask which listed workspace to use and retry with its ID.
- Use `openwiki_list_workspaces` or `openwiki_list_wikis` when workspace membership itself needs to be discovered.
- If the retrieval tools are unavailable, read `openwiki/quickstart.md` and follow its links to the relevant pages.
- Treat source code and tests as authoritative. A brief's unknowns and review items are verification gaps, not automatic requirements.
- Prefer the narrowest quiet validation that proves the changed behavior. Preserve complete failure output.

Use the repository's documented maintenance process to refresh generated pages after source changes. Check its configuration and completed runs before relying on automatic updates. Do not hand-edit generated OpenWiki pages unless explicitly asked; prefer updating source code/docs and letting OpenWiki regenerate.

<!-- OPENWIKI:END -->
