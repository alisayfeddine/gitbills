# GitBills for VS Code, Cursor and Windsurf

Your branch's GitBills preflight in the status bar, before you push: the 14-rule security X-Ray, the slop checks and
the repository's AGENTS.md policy, offline. One command copies the pull request receipt; another opens the
repository's triage queue on gitbills.com.

## The status bar

| It shows | When `gitbills preflight --json` |
| --- | --- |
| `GitBills: ready`, with a shield | exits 0 with `ready` (or `empty_diff`, nothing to check yet) |
| `GitBills: review`, with an eye | exits 0 with `review_recommended` |
| `GitBills: blocked`, on the error colour | exits 1: `blocked_security`, `blocked_slop` or `blocked_policy` |
| `GitBills: can't check`, with a question mark | exits 2 (no base branch, or HEAD is already on it), or cannot run: no `uvx`, a timeout, or no `gitbills-preflight/1` report |

The tooltip lists the grade, the counts, the top five findings with their one-line fixes, and what to do next; for
"can't check", the reason gitbills gave. Click the item for the three commands.

It checks the repository of the active editor (else the first one open) and runs again when that repository's
branch or HEAD commit changes (from VS Code's built-in git extension), when you run **GitBills: Run PR Preflight**,
and when a `gitbills.*` setting changes. Never on keystrokes or saves, and one run at a time: changes during a run
leave one more run to follow it, never a pile.

## Commands

- **GitBills: Run PR Preflight**: check the branch now.
- **GitBills: Copy PR Receipt Markdown**: run `gitbills preflight --markdown` and copy exactly what it prints, for the
  pull request description.
- **GitBills: Open Repo Triage Queue on GitBills**: open `https://gitbills.com/<owner>/<repo>` for the repository's
  `upstream` remote on github.com (a fork's parent), else its `origin`.

## Settings

- `gitbills.command`, by default `["uvx", "--from", "gitbills==0.12.0", "gitbills"]` (this release, from PyPI, with
  [uv](https://docs.astral.sh/uv/)): an array of the executable and its first arguments, or one string, the path of a
  `gitbills` executable. For example:
  - `"/home/me/.local/bin/gitbills"`, after `uv tool install gitbills==0.12.0` or `pipx install gitbills==0.12.0`
  - `["node", "/path/to/gitbills/bin/gitbills.js"]`, from a checkout of the `v0.12.0` tag
  - `["npx", "--yes", "github:fitzss/gitbills#v0.12.0"]` on macOS and Linux (on Windows npx is a `.cmd` file, which
    needs a shell: use one of the others)
- `gitbills.origin`, by default `https://gitbills.com`: where receipt links and the queue point. An `https://` origin,
  or `http://` on `localhost` or `127.0.0.1`, with no path.

Both are user (or remote) settings only: a workspace's `.vscode/settings.json` cannot change what runs.

## What it runs, and what it never does

- **No telemetry, no network request of its own.** It runs `gitbills preflight`, which reads the local diff and the
  base branch's AGENTS.md and sends nothing (the default `uvx` fetches gitbills from PyPI once). The one page it opens
  is the triage queue, when you ask for it.
- **No shell.** gitbills runs through `child_process.execFile` with an argument array, so no path or setting is ever
  read by a shell.
- **Nothing from the workspace runs.** gitbills starts in the extension's own folder, with the repository passed as
  `--cwd`: on Windows a bare name is looked for in the current folder first, and npx and uvx read config files from
  it, so a repository's planted `uvx.exe`, `.npmrc` or `uv.toml` never comes into play. In Restricted Mode (an
  untrusted folder) the extension stays off.
- **Bounded.** One gitbills process at a time, at most 15 seconds and 1 MiB of output each.
- **Text is data.** The tooltip is plain text, never Markdown, so it holds no link and no command; every value from
  the report is checked, and control, bidi and zero-width characters show as `[U+XXXX]`.

## Build and install

```sh
node integrations/vscode/build.js
```

writes `dist/gitbills-vscode-v0.12.0.vsix` with Node's standard library only (no vsce, nothing to install):
`extension.vsixmanifest`, `[Content_Types].xml`, and under `extension/` this folder's `package.json`, `extension.js`,
`lib.js` and `README.md`, the repository's `LICENSE` (as `LICENSE.txt`) and the 128-pixel icon `extension/build.js`
draws. The same files always make the same bytes; `--out <file>` writes it elsewhere. Then:

```sh
code --install-extension dist/gitbills-vscode-v0.12.0.vsix
cursor --install-extension dist/gitbills-vscode-v0.12.0.vsix
windsurf --install-extension dist/gitbills-vscode-v0.12.0.vsix
```

or **Extensions: Install from VSIX...** in any of the three. To try it without installing, start
`code --extensionDevelopmentPath=integrations/vscode` from the repository root.

## Files

| File | What it is |
| --- | --- |
| `package.json` | The manifest: three commands, two settings, no dependencies. |
| `extension.js` | The editor glue: the status bar, the git extension's events, the commands. |
| `lib.js` | The logic, with no VS Code API: the command line, the runner, a report as status text, remotes. |
| `build.js` | Writes the `.vsix`. Not part of it. |

`node --test test/` runs `test/vscode.test.js`: the manifest, the package unpacked entry by entry, the runner against
the real gitbills, every verdict and hostile reports, and the extension against a stand-in for the VS Code API.
