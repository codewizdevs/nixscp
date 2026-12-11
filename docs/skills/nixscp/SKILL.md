---
name: nixscp
description: Access remote servers through NixSCP instead of ssh/scp/rsync, and read or update the notes the user keeps about them. Use whenever a task needs a command, file download/upload, log, deploy, tunnel or site note on a remote server or a site saved in NixSCP, or the user says "ssh", "server", "on the box", "deploy", "nixscp".
---

# NixSCP remote access

Use `nixscp` for every remote server operation. Do NOT use `ssh`, `scp`, `sftp` or `rsync`
directly, and never ask for or look for passwords/keys: NixSCP (the desktop app) holds the
credentials and connects on the user's behalf.

## Prefer the MCP tools when loaded

The `nixscp` MCP server is registered for all projects (`claude mcp add --scope user nixscp -- nixscp --mcp`).
If its tools are available (`list_sites`, `run_command`, `download_file`, `upload_file`,
`read_note`, `write_note`, `request_access`, possibly deferred: load them via ToolSearch "nixscp"), use them instead of the CLI below.
Use the CLI for things the MCP tools don't cover: tunnels, streaming stdin to a remote
command (`cat > file < local`), and tar-to-stdout folder downloads.

## Always start with

```bash
nixscp --list
```

Use a site name exactly as listed (e.g. `Clients/Acme/web1`). Sites not
listed are not available. The PERMITTED column shows what each site allows: `commands`, `files`
(or `downloads` only), `tunnels`, `note` (read its note), `note-edit` (read and replace it).
The APPROVAL column says `asks user` when each request waits for the user, with `(allowed until HH:MM)` while a
time window is open (`allowed_until` in `list_sites`), or `automatic`.
A HOST of `(note)` is a note item: no server, only a note. If a name is refused because more
than one site has it, the message names each site's own name: pick the one whose HOST and USER
in `--list` match the server you mean, and if you cannot tell, ask the user. If the list is empty or the command
fails, NixSCP is not running or
is locked: ask the user to start/unlock it and enable Agent Access for the site.

## Commands

| Need | Command |
|---|---|
| Run a command | `nixscp --connect "<site>" --cmd "<command>"` |
| Download a file | `nixscp --get "<site>" <remote-file> [<local-file-or-dir>]` |
| Upload a file | `nixscp --put "<site>" <local-file> [<remote-file-or-dir>]` |
| Download a folder | `nixscp --connect "<site>" --cmd "tar czf - -C <parent> <dir>" > out.tar.gz` |
| Stream data to the server | `nixscp --connect "<site>" --cmd "cat > /path/file" < local-file` |
| Tunnel (like ssh -L) | `nixscp --tunnel "<site>" 5433:localhost:5432` (run in background) |
| Read the site's note | `nixscp --note "<site>"` |
| Replace the site's note | `nixscp --note-set "<site>" <file>` (or the text on stdin) |
| Ask for a time window on an "asks user" site | `nixscp --allow "<site>" 2h` (`90m`, `1h30m`; at most `24h`) |

Full reference: `nixscp --help`.

## Site notes

The user keeps a note per site in NixSCP (where the logs are, what runs there, what not to
restart, who to call), and note items (`(note)` in the list) for things that are not a server,
such as office network details.

- Before working on a site whose permissions include `note` or `note-edit`, read its note
  (`read_note` or `nixscp --note`) and follow it. It needs no connection to the server.
- With `note-edit`, record what you found or changed when it will matter next time
  (`write_note` or `nixscp --note-set`). This replaces the WHOLE note (max 64 KB): read it
  first, keep what is still true, and add to it rather than rewriting the user's text.
  Notes are shared memory for later agents: whenever a site has
  `note-edit`, add what the next agent would need (web root, deploy steps, caches,
  log paths, gotchas, dated log of notable changes), without asking first. Keep the user's
  own text at the top and put agent additions under an "Agent notes" heading.
  (`write_note` takes `site` and `text`.)
- Notes are stored encrypted, so they MAY hold secrets (DB passwords, API keys, tokens) when
  useful for later work. Keep secrets in notes only, never in commands, local files or
  chat output beyond what the task needs.
- Permissions change: if `note` was missing earlier in a session, re-run `list_sites` before
  assuming it is still unavailable.
- A note item has no server: only `--note`/`--note-set` (`read_note`/`write_note`) work for it.
- Note requests are asked about (on "asks user" sites) and logged like other requests.

## Rules for the remote command

- No TTY: never run interactive programs (vim, less, top, password prompts). Use
  `--no-pager`, `-y`, `top -bn1`, `tail -n`.
- Sites with command rules refuse what they cannot check: `$variables`, `$(...)`, comments,
  here-documents, line continuations, `VAR=value` prefixes, `if`/`for`, subshells and braces.
  Use plain commands joined with `;`, `&&`, `||`, `|`, and single-quote text containing such
  characters. Expand any variables LOCALLY before building the command string.
- Exit code 255 = NixSCP error (denied, locked, not running, connection failure); other codes
  are the remote command's exit code.
- Commands are logged by NixSCP; never put secrets in a command, and don't print secret
  config values (e.g. grep wp-config.php for constant names, not passwords/keys).

## Approval-gated sites ("asks user")

Each request waits until the user approves it in the NixSCP window. So:
- For more than two or three requests, ask once for a time window first: the `request_access`
  tool (`site`, `hours`, fractions allowed) or `nixscp --allow "<site>" 1h`. Size it to the task
  (an hour for a look around, longer for a deploy or a migration), never the maximum by
  default. Say what you asked for and why before the call; the user sees the time in the
  question and may answer with that time, 1 hour, 24 hours, Always or Deny.
- The answer tells until when requests run without asking (`allowed_until`; `list_sites`
  shows it too). A denial is an error, not the end of the task: go on request by request.
- When a longer task is about to outlast the window, ask again with `request_access` for the
  time still needed; asking for less than what is left is answered without a question.
- Never ask for more time to get around a refusal, and do not ask for a window on a site
  whose approval is `automatic` (none is needed) or for a single request.
- Batch read-only exploration into a few large commands (`a ; b ; c`) instead of many small
  ones, and redirect long output to a local file in the scratchpad, then read it.
- Tell the user you are waiting for approval before sending a request that will ask.

## Changing files on production

Only when the user asks for the change to go live. Use one request that:
1. verifies the live file is unchanged since it was downloaded (`echo '<sha256>  <path>' | sha256sum -c --quiet -`),
2. backs it up outside the web root (e.g. `~/tmp/<file>.bak-YYYYMMDD`),
3. uploads to a temp file, verifies its sha256 (and `php -l` for PHP),
4. `mv`s it into place with the original permissions.
Then report the backup path and how to roll back, and mention caches (Varnish/Cloudflare)
that may need purging.
