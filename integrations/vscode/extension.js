// GitBills for VS Code, Cursor and Windsurf: the editor glue around lib.js. The status bar shows the preflight verdict
// of the workspace's repository (the active editor's, else the first one open), refreshed when its branch or HEAD
// commit changes (from the built-in git extension), on the command, and when the settings change: never on keystrokes,
// and one run at a time. It sends nothing anywhere and keeps no telemetry: gitbills preflight runs offline.
'use strict';
const lib = require('./lib.js');

const RUN = 'gitbills.runPreflight';
const COPY = 'gitbills.copyReceiptMarkdown';
const QUEUE = 'gitbills.openRepoQueue';
const MENU = 'gitbills.showActions';
const ACTIONS = Object.freeze([
  {label: '$(play) Run PR Preflight', description: 'this branch, offline', command: RUN},
  {label: '$(copy) Copy PR Receipt Markdown', description: 'gitbills preflight --markdown', command: COPY},
  {label: '$(link-external) Open Repo Triage Queue on GitBills', description: 'the open pull requests, sorted', command: QUEUE},
]);
const BACKGROUNDS = Object.freeze({error: 'statusBarItem.errorBackground', warning: 'statusBarItem.warningBackground'});
const NO_REPO = 'GitBills: open a folder that is a git repository first.';

/** VS Code's entry point. The export, status(), is the status bar's current state for other extensions. */
function activate(context) {
  const {status} = start(require('vscode'), context);
  return {status};
}

/** The extension against a vscode API object (VS Code's, or a stand-in under node --test); deps.execFile replaces node's. */
function start(vscode, context, deps = {}) {
  const runner = lib.createRunner(deps.execFile ? {execFile: deps.execFile} : {});
  const item = vscode.window.createStatusBarItem('gitbills.status', vscode.StatusBarAlignment.Left, 0);
  item.name = 'GitBills';
  item.command = MENU;
  const watchers = new Map();  // repository root -> its state listener
  let git = null, last = null, ran = null, checked = null, disposed = false;
  const subs = context.subscriptions;
  subs.push(item, {dispose() {
    disposed = true;
    runner.dispose();
    for (const w of watchers.values()) w.dispose();
    watchers.clear();
  }});

  function settings() {
    const c = vscode.workspace.getConfiguration('gitbills');
    const origin = lib.cleanOrigin(c.get('origin'));
    return {command: lib.resolveCommand(c.get('command')), origin: origin ?? lib.DEFAULT_ORIGIN,
      originNote: origin === null ? `gitbills.origin is not an https origin (or http on loopback): ${lib.DEFAULT_ORIGIN} is used.` : null};
  }

  // The repository to check: the active editor's, else the one checked last (an output or settings tab moves nothing),
  // else the first the git extension opened (no git extension: the first folder).
  function target() {
    if (git) {
      const uri = vscode.window.activeTextEditor?.document?.uri;
      const repos = git.repositories;
      const repo = (uri?.scheme === 'file' && git.getRepository(uri)) || repos.find(r => r.rootUri.fsPath === checked) || repos[0];
      return repo ? {root: repo.rootUri.fsPath, repo} : null;
    }
    const folder = (vscode.workspace.workspaceFolders ?? []).find(f => f.uri.scheme === 'file');
    return folder ? {root: folder.uri.fsPath, repo: null} : null;
  }

  function show(status, root) {
    if (disposed) return;
    last = {...status, root};
    item.text = status.text;
    // A plain string: VS Code shows it as text, never as Markdown, so nothing in it can be a link or a command.
    item.tooltip = `${status.tooltip}\n\nClick for GitBills actions.`;
    item.backgroundColor = Object.hasOwn(BACKGROUNDS, status.tone) ? new vscode.ThemeColor(BACKGROUNDS[status.tone]) : undefined;
    item.accessibilityInformation = {label: status.text.replace(/^\$\([^)]*\) /, ''), role: 'button'};
    item.show();
  }

  const refresh = lib.singleFlight(async () => {
    const t = disposed ? null : target();
    if (!t) { last = null; if (!disposed) item.hide(); return; }
    const {command, origin, originNote} = settings();
    if (command.error) { show(lib.cannotCheck(command.error), t.root); return; }
    show({state: 'checking', text: '$(sync~spin) GitBills: checking', tone: 'muted', tooltip: `GitBills preflight of ${lib.plainText(t.root, 300)}`}, t.root);
    try {
      const r = await runner.run(command, ['preflight', '--json', '--cwd', t.root], {GITBILLS_ORIGIN: origin});
      if (r.failure === 'closed') return;
      const status = lib.parsePreflightStatus(r.code, r.stdout, r.stderr, r.failure);
      show(originNote ? {...status, tooltip: `${status.tooltip}\nNote: ${originNote}`} : status, t.root);
    } catch (e) {
      show(lib.cannotCheck(`an unexpected error: ${e && e.message}`), t.root);
    }
  });

  // A run is due when the repository to check, its branch or its HEAD commit is not the last run's (a save, a stage or
  // a fetch changes none of them); `force` runs anyway (the command, new settings).
  function due(force = false) {
    const t = target();
    if (!force && t?.repo && !t.repo.state.HEAD) return undefined;  // not read by the git extension yet: its first status calls back
    const key = t ? `${t.root}\n${t.repo ? lib.headKey(t.repo.state.HEAD) : ''}` : '';
    if (!force && key === ran) return undefined;
    ran = key;
    checked = t ? t.root : null;
    return refresh();
  }
  function watch(repo) {
    const root = repo.rootUri.fsPath;
    // The git extension hands out a new object for a repository on every call: repositories are told apart by root.
    if (!watchers.has(root)) watchers.set(root, repo.state.onDidChange(() => due()));
    due();
  }
  function unwatch(repo) {
    const root = repo.rootUri.fsPath;
    watchers.get(root)?.dispose();
    watchers.delete(root);
    due();
  }

  async function copyReceipt() {
    const t = target();
    if (!t) return vscode.window.showWarningMessage(NO_REPO);
    const {command, origin} = settings();
    if (command.error) return vscode.window.showErrorMessage(`GitBills: ${command.error}`);
    const r = await vscode.window.withProgress({location: vscode.ProgressLocation.Window, title: 'GitBills: preflight --markdown'},
      () => runner.run(command, ['preflight', '--markdown', '--cwd', t.root], {GITBILLS_ORIGIN: origin}));
    const receipt = lib.parseMarkdownReceipt(r.code, r.stdout, r.stderr, r.failure);
    if (receipt.error) return vscode.window.showErrorMessage(`GitBills: no receipt to copy: ${receipt.error}`);
    await vscode.env.clipboard.writeText(receipt.markdown);
    return receipt.blocked
      ? vscode.window.showWarningMessage(`GitBills: receipt copied, but the branch is ${receipt.verdict}: fix its findings before you open the pull request.`)
      : vscode.window.showInformationMessage(`GitBills: receipt copied (${receipt.verdict}): paste it into the pull request description.`);
  }

  async function openQueue() {
    const t = target();
    const slug = (t?.repo ? lib.remoteSlug(t.repo.state.remotes) : null) ?? (t && last?.root === t.root ? last.repo : null);
    const url = slug ? lib.queueUrl(settings().origin, slug) : null;
    if (!url) return vscode.window.showWarningMessage('GitBills: this repository has no github.com remote named upstream or origin.');
    return vscode.env.openExternal(vscode.Uri.parse(url));
  }

  async function showActions() {
    const pick = await vscode.window.showQuickPick(ACTIONS, {placeHolder: 'GitBills'});
    return pick ? vscode.commands.executeCommand(pick.command) : undefined;
  }

  subs.push(
    vscode.commands.registerCommand(RUN, () => (target() ? due(true) : vscode.window.showWarningMessage(NO_REPO))),
    vscode.commands.registerCommand(COPY, copyReceipt),
    vscode.commands.registerCommand(QUEUE, openQueue),
    vscode.commands.registerCommand(MENU, showActions),
    vscode.window.onDidChangeActiveTextEditor(() => due()),
    vscode.workspace.onDidChangeWorkspaceFolders(() => due()),
    vscode.workspace.onDidChangeConfiguration(e => { if (e.affectsConfiguration('gitbills')) due(true); }),
  );

  const ready = (async () => {
    try {
      const ext = vscode.extensions.getExtension('vscode.git');
      const exports = ext ? (ext.isActive ? ext.exports : await ext.activate()) : null;
      git = exports && exports.enabled ? exports.getAPI(1) : null;
    } catch {
      git = null;  // the git extension is off: the first workspace folder is checked on start and on the command
    }
    if (git && !disposed) {
      subs.push(git.onDidOpenRepository(watch), git.onDidCloseRepository(unwatch));
      for (const repo of git.repositories) watch(repo);
    }
    due();
  })();
  const status = () => (last ? {state: last.state, text: last.text, tooltip: last.tooltip, root: last.root} : null);
  return {ready, status};
}

module.exports = {activate, start};
