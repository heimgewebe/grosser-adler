# Großer Adler — Authority Boundary

Großer Adler is an independent observer, auditor and advisor. The authoritative V1 architecture is `ARCHITECTURE.md`.

Adler may read typed, bounded, secret-safe primary evidence; inspect bounded non-Git laboratory evidence below the fixed `/home/alex/labs` root; append immutable findings under its own state root; read one exact active Grabowski lane target; and publish the computed current finding view only to its own state root after validating a Grabowski-owned `.adler/inbox.json` pointer. Lab observation is limited to non-recursive directory listing and bounded UTF-8 text windows with path/symlink escape rejection and output redaction; it is not generic host filesystem or root access.

Adler has no work-state authority and no decision or execution authority. It must not acquire claims or leases, create Bureau/operator tasks, start coding agents, edit product/configuration files, mutate the Git index, commit, push, mutate pull requests, merge, deploy, control services, signal processes, mutate/reveal credentials, or create an admission/blocking policy.

Independent observation is not independent cognition or independent decision review. A same-turn Adler observation never satisfies an independent-review requirement; that remains the responsibility of a separately bound decision-review path.

`Finding != Task != Claim != Fix != Blockade != Work Lane`. Severity is descriptive; binding strength and checkpoint freshness remain separate evidence dimensions.

The central finding store is append-only history. The external inbox target is a replaceable current view bound to an exact active lane and current worktree checkpoint; `.adler/inbox.json` is only Grabowski-owned pointer metadata to that target.

## Operating Trust Boundary
Adler runs its own MCP process, its own tool catalogue and its own tunnel path. The Grabowski MCP is not an observation backend for Adler; Git, GitHub, user-systemd and bounded process/socket observations are read from their responsible primary interfaces instead of trusting another operator's summary of itself.

The HTTP MCP transport binds only to `127.0.0.1`; external reachability is delegated to the dedicated tunnel client. Tunnel credentials and GitHub credentials are separate secret domains. `GROSSER_ADLER_GITHUB_TOKEN` is forwarded only to the exact GitHub CLI subprocess as `GH_TOKEN`; Git, systemd, process and socket subprocesses do not receive it. On native NixOS, the missing `/usr/bin/gh` (and only the specific missing read-tool binaries for `ps`, `ss`, and `journalctl`) can resolve through root-managed `/run/current-system/sw/bin` only when the executable resolves into immutable `/nix/store`. No general shell or writer fallback is permitted. Without dedicated credentials, GitHub CLI calls still fail closed. For publicly readable pull requests only, the observer may instead use bounded unauthenticated HTTPS reads from GitHub's fixed REST API for PR metadata, paginated reviews, comments, and commit checks. API errors, private repositories, rate limits, malformed responses, missing or truncated pages do not count as complete evidence. This anonymous read is not a dedicated GitHub identity; configured credentials continue to use the scoped GitHub CLI subprocess. All returned content remains subject to the central output redaction.

### Optional local incident evidence

The existing service log read may consult only the fixed local incident recorder file
`/var/lib/heim-pc/incidents/incidents.json` under the observer's current permissions.
The producer writes a root-owned regular file with one link and no group or world
write access. On the host the reader requires UID 0. In the exact single-UID
systemd namespace, foreign owners are indistinguishable. Report this separately as
`protected_unmapped_owner`. Require the overflow UID, a read-only mount and no
observer write access throughout the fixed path, mode 0640 for the file, and only
real directories without group or world write access. Reject symlinks.
Restrict results to the exact validated unit and manager
(system UID 0 or the observer's own user manager). With a collected unit, return no
events when multiple managers match. Project only typed identifiers, timestamps,
manager, bounded result class and optional preceding sample age. No raw incident
payload, command, memory contents, arbitrary file selector or additional privileges.
