# Changelog

## Unreleased

### Monitoring access migration

- Monitoring reads, resolution updates, and source-map uploads now require a server-registered project token. Set `SHIPSAFE_PROJECT_TOKEN_HASHES` on the API and `SHIPSAFE_API_TOKEN` for updated CLI/MCP clients; see `packages/api/README.md` before deploying. Missing configuration fails closed. Public browser event ingestion and health checks remain available.
- Resolution updates include the project ID in their database condition, preventing cross-project changes through a different URL project.

- Respect staged/file scope in graph findings while preserving analysis of affected callers and sinks across the full project graph.
- Require request parameters or route context before treating generic handler names as HTTP entry points; CLI and MCP command handlers no longer receive missing-HTTP-auth findings solely because of their names.

- Remove symlinks and repository-authored ignore files from disposable remote audit checkouts before scanning; bound checkout traversal to prevent loops and excessive work.

- Report an incomplete scan when a required built-in engine fails instead of issuing a misleading clean grade.
- Detect request property and bracket expressions passed directly to child_process exec and execSync.
- Scope the Docker USER check to actual FROM directives so SQL queries do not trigger Docker findings.
- Parse URL hostnames before applying the environment scanner domain allowlist; reject lookalike hosts and domains hidden in userinfo or paths.
- Include AGENTS.md, global .claude/CLAUDE.md, project settings.local.json, and modern .claude/skills/*/SKILL.md in environment checks.
- Refresh runtime and development dependencies across CLI, API, and monitor; align tests on patched Vitest 4.1.11.

The npm package remains v1.4.0 until the next release is published.
