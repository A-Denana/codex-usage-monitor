# Codex Usage Monitor for Linux (experimental)

This is a **read-only Linux implementation** for **Codex + Z.ai**. It does not replace or modify the Windows Rust application in `src/`. A Python quota reader is desktop-independent; the included XML presentation currently targets **XFCE GenMon**. GNOME Shell and KDE Plasma panel integrations are **not included** yet.

## Requirements

- Linux, Python 3.10+, a signed-in Codex CLI, and either a native Z.ai API key or a signed-in ZCode on this Linux account
- `cryptography` Python package only when using ZCode authentication
- XFCE and `xfce4-genmon-plugin` only if using the panel display
- HTTPS access to the quota endpoints; no extra provider subscription or API purchase

## Install (no `sudo` Python packages; no changes to Windows)

Run from repository root **in a Linux terminal**:

```bash
uv venv ~/.local/share/codex-usage-monitor/venv
uv pip install --python ~/.local/share/codex-usage-monitor/venv/bin/python 'cryptography>=43,<47'
~/.local/share/codex-usage-monitor/venv/bin/python linux/codex_usage.py --check
~/.local/share/codex-usage-monitor/venv/bin/python linux/codex_usage.py --json
```

Use your actual checkout path in GenMon's **Command** setting, with quotes around it:

```bash
/home/denana/.local/share/codex-usage-monitor/venv/bin/python '/mnt/d/Denana/Distinct/Python/Data_analysis_Projects/codex-usage-monitor-linux/linux/codex_usage.py' --genmon
```

The example path above uses the separate `codex-usage-monitor-linux` worktree created during setup. Adjust it if you chose a different worktree directory.

Set **Period** to `30` seconds. The program caches quota responses for at least **five minutes** per provider to avoid excess requests. The panel refreshes locally from that cache. Choose GenMon's text display mode; the output uses two colored text rows and five-segment bars. On panels that are too short for two rows, adjust panel height or select a different placement.

The generic CLI also works outside XFCE:

```bash
python3 linux/codex_usage.py --check                # local-only; no network
python3 linux/codex_usage.py --json                 # portable results, no credentials
python3 linux/codex_usage.py --json --refresh       # explicitly bypass cache
python3 -m unittest discover -s linux/tests -v     # offline tests
```

For ZCode authentication, use the venv Python if `cryptography` is missing system-wide.

## Quota display

- `5h` is the short session window; `7d` is the weekly window. Percentages are **USED**, not remaining.
- `--` means the service didn't return that window; it does **not** mean 0% used.
- `*` means the last request failed and the displayed values are **stale**.
- `AUTH` covers missing, invalid, expired, or undecryptable credentials. `DEPS` indicates missing `cryptography`, `NET` a network failure, `429` rate limiting, `5XX` a server error, and `ERR` other failures.
- Hover over the panel to see reset times, update time and error status. To refresh explicitly, run `--json --refresh`; do not put `--refresh` in GenMon's recurring command.

## Credentials and privacy

Codex reads `$CODEX_HOME/auth.json` (or `~/.codex/auth.json`). Z.ai sends its selected credential as a bearer header over HTTPS to `GET https://api.z.ai/api/monitor/usage/quota/limit` and rejects redirects.

Only quota percentages, reset timestamps, sanitized error categories, and last-update timestamps are cached under `~/.cache/codex-usage-monitor/` (or `$XDG_CACHE_HOME`), with user-only permissions. Tokens are never saved by this monitor. It never refreshes, rewrites, or uploads credential files and does not send telemetry. Python cannot guarantee zeroization of its in-memory strings; do not use this on untrusted shared hosts. HTTP proxies inherited from your Linux environment should also be trusted.

## Linux Z.ai authentication

The preferred source is `~/.config/codex-usage-monitor/zai-api-key`. Put the API key in the file using a private editor or secret manager, and keep the file mode at `0600` (`0400` also works). The monitor requires a regular file owned by its effective user. It rejects symlinks at the key and at each directory from the home directory through `~/.config/codex-usage-monitor`. These directories must be owned by the effective user or root and have no group or other write bits. Search permission is sufficient for directory traversal.

The file contains one `id.secret` value, with nonempty segments using ASCII letters, digits, underscores, or hyphens. A single trailing LF or CRLF is optional. The size limit is 16 KiB including the line ending. Keep the key out of command arguments and shell history.

An unreadable or invalid explicit path produces `AUTH` without attempting ZCode authentication. If the explicit path is absent, the monitor reads `~/.zcode/v2/credentials.json`. The offline `--check` command reports the explicit file as `valid`, `absent`, or `invalid`. A `valid` result means the file passed local checks. Use `--json --refresh` to verify service acceptance or pick up a credential change before the cache expires.

ZCode account login stores an encrypted `oauth:zai:access_token` record, while
manual API-key login may also store a provider-specific `:api-key` record. The
Linux adapter supports both modes:

- If exactly one Z.ai-labeled `:api-key` exists, decrypt and use it with the
  quota API. Multiple matching manual keys fail closed with `AUTH`.
- Otherwise decrypt the exact `oauth:zai:access_token` entry and send its opaque
  access token directly to the quota API.
- The adapter never uses `zcodejwttoken` (ZCode platform identity) or other
  providers' entries as a Z.ai bearer token.

ZCode decryption derives its key from `zcode-credential-fallback:linux:<home>:<username>` unless `ZCODE_CREDENTIAL_SECRET` is set. Sign in directly on Linux. If ZCode used a custom secret at login, make that same secret available in the GenMon process environment.

## Status and limits

**Experimental Linux panel integration; both Codex and Z.ai quota endpoints were verified against live accounts on November 10, 2026.** Codex was verified against a real Linux login; Z.ai still requires an on-device request after credential selection. Unit tests use offline fixtures, not user credentials. Codex and Z.ai endpoints may change; a failed request is reported without invented values. This is not currently a packaged Linux binary, a GNOME Shell extension, or a Plasma widget.
