# Placeholder-Only Redaction Register

This public register never contains a real private value. It records the
treatment class, the allowed public substitute, and where the value may exist.

| ID | Private data class | Public substitute | Treatment |
|---|---|---|---|
| R-01 | Local account/user-profile name in a path | `<LOCAL_ACCOUNT>` or `%USERPROFILE%` | Never embedded in public code, examples, commit content, or docs |
| R-02 | Literal desktop path from private source | Caller-selected `-LogPath`; `<PRIVATE_BACKUP_DIR>` in docs | Removed from successor; generic detector NDS-R01 |
| R-03 | Local host/machine/WSL distribution name | `<HOST>`, `<DEV_HOST>`, `<DISTRIBUTION>` | Keep out of committed evidence and screenshots |
| R-04 | Personal email address | Public GitHub noreply identity for commits only | No personal email in repository content; CI/commit metadata uses public handle |
| R-05 | DNS server addresses and interface aliases | `<DNS_SERVER>`, `<INTERFACE_ALIAS>` | May appear in runtime JSONL; gitignored and never shown in docs examples as real |
| R-06 | Network profile names/Wi-Fi SSIDs | `<NETWORK_PROFILE>` | Same as R-05 |
| R-07 | Real registry exports / prior values | `<RECORDED_PRIOR_INTEGER>`, `<RECORDED_REGISTRY_PATH>` | Private backup only; never committed |
| R-08 | Cloudflare WARP status/host inventory | `<SERVICE_STATE>` | Runtime evidence only; observed at run time, not hard-coded |
| R-09 | API tokens, passwords, private keys, browser cookies | None — never publish | Generic secret-prefix detector NDS-R03; `.gitignore` excludes common key containers |
| R-10 | Runtime evidence filenames and content | No public substitute; keep private | `*.jsonl`, `evidence/` ignored; synthetic example only |
| R-11 | Local-only literal pattern list | None | `.redaction-patterns.local` ignored; template contains placeholders only |

## Allowed public identities

- GitHub handle: `@amnesiacpy` / `amnesiacpy`.
- Public repository URLs under `https://github.com/amnesiacpy/`.
- Git commit author/committer name `amnesiacpy` and the GitHub-provided
  noreply address for that public handle if needed by Git configuration. This
  is a public service alias for attribution, not a private mailbox, and the
  literal address is not stored in repository content.

## Detection layers

1. **Generic path detector:** flags literal drive-letter `\Users\<name>`
   paths unless the next character begins a placeholder (`<`).
2. **Email detector:** flags email-shaped strings. Public noreply attribution
   is not written into repository files, so no exception is needed in content;
   commit metadata is outside the file scan.
3. **Token detector:** flags common GitHub, OpenAI-style `sk-`, AWS access
   key, and Slack token prefixes. This is a backstop, not secret scanning.
4. **Private literals:** an operator may copy
   `scripts/redaction-patterns.example.txt` to `.redaction-patterns.local`,
   replace placeholders with local private literals, and run the scan. That
   file is gitignored and must never be committed. Release QC may pass a
   temporary external pattern file instead.
5. **Manual semantic review:** automated regexes cannot recognize every
   personal detail. Review prose, screenshots, commit messages, and local
   artifacts separately.

The checker prints only relative file, line number, rule ID, and description.
It never echoes the matching text. A generic scan with zero findings is not a
substitute for reviewing whether a sentence itself reveals private context.

## If redaction fails

1. Do not push.
2. Replace the matched value with an allowed placeholder or remove the
   sentence.
3. If a secret was ever staged or committed—even locally—do not assume deletion
   from the latest tree is sufficient. Revoke/rotate the secret, assess the
   history, and use an approved history-rewrite procedure only on your own
   repository with a verified backup.
4. Re-run parser, tests, validator, and a fresh pre-push diff review.
