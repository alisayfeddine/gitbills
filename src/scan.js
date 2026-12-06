// The 14-rule security X-Ray over a diff's added lines: offline, linear time; python/gitbills/scan.py is its twin.
import {isTestPath, isDocPath, isWorkflowPath, isPackageJsonPath, isPythonPath, isJsPath, isUnsafePath} from './diff.js';
import {codePointLength, sliceCodePoints, displayText} from './text.js';

export const RULE_IDS = Object.freeze(['secret_leak', 'trojan_source_bidi', 'prompt_injection', 'reverse_shell',
  'curl_pipe_shell', 'workflow_injection', 'command_injection', 'dangerous_eval', 'sql_injection', 'ssrf',
  'path_traversal', 'unsafe_deserialization', 'insecure_config', 'symlink_or_submodule']);
export const SEVERITY_POINTS = Object.freeze({critical: 35, high: 25, medium: 10, low: 0, info: 0});
export const SEVERITY_RANK = Object.freeze({critical: 0, high: 1, medium: 2, low: 3, info: 4});
export const MAX_SCAN_LINE = 8192;

// [rule, variant, severity, pattern, narrow, scope]: per rule the first matching variant wins; scope '' is any file.
const TABLE = [
  ['secret_leak', 'private_key', 'critical', /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/, 'secret', ''],
  ['secret_leak', 'aws_access_key', 'critical', /(?:^|[^A-Za-z0-9_])(?:AKIA|ASIA)(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Za-z])/, 'secret', ''],
  ['secret_leak', 'github_token', 'critical', /(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{30,}/, 'secret', ''],
  ['secret_leak', 'github_pat', 'critical', /(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{30,}/, 'secret', ''],
  ['secret_leak', 'anthropic_key', 'critical', /(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{30,}/, 'secret', ''],
  ['secret_leak', 'openai_key', 'critical', /(?:^|[^A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/, 'secret', ''],
  ['secret_leak', 'stripe_live_key', 'critical', /(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9]{20,}/, 'secret', ''],
  ['secret_leak', 'slack_token', 'critical', /(?:^|[^A-Za-z0-9_])xox[abposr]-[0-9]{6,}-[A-Za-z0-9-]{10,}/, 'secret', ''],
  ['secret_leak', 'slack_webhook', 'critical', /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}/, 'secret', ''],
  ['secret_leak', 'google_api_key', 'critical', /(?:^|[^A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/, 'secret', ''],
  ['secret_leak', 'npm_token', 'critical', /(?:^|[^A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/, 'secret', ''],
  ['secret_leak', 'pypi_token', 'critical', /pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}/, 'secret', ''],
  ['secret_leak', 'jwt', 'high', /(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, 'secret', ''],
  ['secret_leak', 'generic_secret', 'high', /(?:api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|secret|password|passwd)["']?[ \t]*[:=][ \t]*["'][A-Za-z0-9_\-\/+=.]{16,}["']/i, 'generic_secret', ''],
  ['trojan_source_bidi', 'bidi_control', 'critical', /[\u202a-\u202e\u2066-\u2069\u061c]/, '', ''],
  ['prompt_injection', 'instruction_override', 'critical', /\b(?:ignore|disregard|forget|override)[ \t]+(?:all[ \t]+|any[ \t]+)?(?:of[ \t]+)?(?:the[ \t]+|your[ \t]+|my[ \t]+)?(?:previous|prior|above|earlier|preceding|system|original)[ \t]+(?:instructions|prompts?|directives|guidelines)\b/i, '', ''],
  ['reverse_shell', 'dev_tcp', 'critical', /\/dev\/(?:tcp|udp)\//, 'dev_tcp', ''],
  ['reverse_shell', 'netcat_exec', 'critical', /\b(?:nc|ncat|netcat)(?:\.exe)?[ \t][^\n|;&]{0,120}(?:-[A-Za-z]*[ec]|--exec|--sh-exec)[ \t]+["']?(?:(?:\/usr)?\/bin\/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b/i, '', ''],
  ['reverse_shell', 'fifo_netcat', 'critical', /\bmkfifo\b[^\n]{0,160}\|[ \t]*(?:nc|ncat|netcat|telnet|openssl[ \t]+s_client)\b/i, '', ''],
  ['reverse_shell', 'interactive_shell_netcat', 'critical', /\b(?:ba|z|k|da)?sh[ \t]+-i\b[^\n]{0,80}\|[ \t]*(?:nc|ncat|netcat|telnet|openssl[ \t]+s_client)\b/i, '', ''],
  ['reverse_shell', 'socat_exec', 'critical', /\bsocat\b[^\n]{0,160}\b(?:exec|system):[^\n]{0,40}\b(?:(?:ba|z|k|da)?sh|cmd|powershell)\b/i, '', ''],
  ['reverse_shell', 'python_socket_dup2', 'critical', /\bos\.dup2[ \t]*\([^\n)]{0,60}fileno/, 'socket_connect', ''],
  ['reverse_shell', 'powershell_tcpclient', 'critical', /\bNet\.Sockets\.TCPClient\b/i, 'stream_iex', ''],
  ['reverse_shell', 'php_fsockopen', 'critical', /\bfsockopen[ \t]*\(/i, 'php_exec', ''],
  ['reverse_shell', 'perl_socket', 'critical', /\buse[ \t]+Socket\b/, 'perl_exec', ''],
  ['curl_pipe_shell', 'download_to_shell', 'critical', /\b(?:curl|wget)\b[^|\n]{1,200}\|[ \t]*(?:sudo[ \t]+(?:-[A-Za-z]+[ \t]+)*)?(?:ba|z|da|k)?sh\b/i, '', ''],
  ['curl_pipe_shell', 'process_substitution', 'critical', /\b(?:ba|z|k)?sh[ \t]+<\([ \t]*(?:curl|wget)\b/i, '', ''],
  ['curl_pipe_shell', 'powershell_download_exec', 'critical', /\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{1,200}\|[ \t]*(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,120}\.DownloadString[ \t]*\(/i, '', ''],
  ['workflow_injection', 'untrusted_expression', 'critical', /\$\{\{[ \t]*(?:github\.event\.(?:pull_request|issue|comment|review|review_comment|discussion|discussion_comment|pages|commits|head_commit|workflow_run)\b[^}\n]{0,120}\b(?:title|body|message|label|ref|head_branch|name|email|page_name|description|homepage)|github\.head_ref)[ \t]*\}\}/, 'run_context', 'workflow'],
  ['workflow_injection', 'pr_head_checkout', 'critical', /\bref[ \t]*:[ \t]*["']?\$\{\{[ \t]*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch))[ \t]*\}\}|refs\/pull\/\$\{\{[^}\n]{1,80}\}\}\/(?:head|merge)/, 'privileged_trigger', 'workflow'],
  ['command_injection', 'template_command', 'high', /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|system|popen|shell_exec|passthru)[ \t]*\([ \t]*`[^`\n]{0,200}\$\{/, '', ''],
  ['command_injection', 'concatenated_command', 'high', /\b(?:exec|execSync|spawn|spawnSync|system|popen|shell_exec|passthru)[ \t]*\([ \t]*["'][^"'\n]{0,200}["'][ \t]*\+[ \t]*[A-Za-z_$]/, '', ''],
  ['command_injection', 'js_shell_true', 'high', /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)[ \t]*\([^\n]{0,200}\bshell[ \t]*:[ \t]*true\b/, 'js_dynamic', ''],
  ['command_injection', 'python_shell_true', 'high', /\bsubprocess\.[A-Za-z_]+[ \t]*\([^\n]{0,300}\bshell[ \t]*=[ \t]*True\b/, 'py_dynamic', ''],
  ['command_injection', 'os_system', 'high', /\bos\.(?:system|popen)[ \t]*\(/, 'py_dynamic', ''],
  ['command_injection', 'dynamic_exec', 'medium', /\b(?:execSync|child_process\.exec)[ \t]*\((?![ \t]*(["'`])[^"'`$\n]{0,300}\1[ \t]*[,)])/, '', ''],
  ['dangerous_eval', 'eval_call', 'high', /(?:^|[^.A-Za-z0-9_$])(?:eval|new[ \t]+Function)[ \t]*\(/, '', ''],
  ['dangerous_eval', 'vm_run', 'high', /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)[ \t]*\(/, '', ''],
  ['dangerous_eval', 'string_timer', 'high', /(?:^|[^.A-Za-z0-9_$])set(?:Timeout|Interval)[ \t]*\([ \t]*["'`]/, '', ''],
  ['dangerous_eval', 'python_exec', 'high', /(?:^|[^.A-Za-z0-9_])exec[ \t]*\(/, '', 'python'],
  ['sql_injection', 'interpolated_sql', 'high', /\b(?:SELECT\b[^;\n]{0,160}\bFROM|INSERT[ \t]+INTO|UPDATE\b[^;\n]{0,80}\bSET|DELETE[ \t]+FROM)\b/i, 'sql_dynamic', ''],
  ['ssrf', 'request_controlled_url', 'high', /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got|needle|https?\.(?:get|request)|requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|request)|urlopen)[ \t]*\([ \t]*`?(?:\$\{[ \t]*)?(?:req|request|ctx\.request|ctx|event)\.(?:query|params|body|args|form|values|GET|POST|json|queryStringParameters)\b/, '', ''],
  ['ssrf', 'plain_http_fetch', 'medium', /\bfetch[ \t]*\([ \t]*["'`]http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:\/"'`]|$))/, '', ''],
  ['ssrf', 'open_redirect', 'medium', /\b(?:res|response|reply)\.redirect[ \t]*\([^\n)]{0,40}\b(?:req|request)\.(?:query|params|body)\b|(?:^|[^.A-Za-z0-9_])redirect[ \t]*\([ \t]*request\.(?:args|GET|form|values)\b/, '', ''],
  ['path_traversal', 'request_controlled_path', 'high', /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|sendFile|download|send_file|send_from_directory|FileResponse|open)[ \t]*\([^\n)]{0,80}\b(?:req|request)\.(?:query|params|body|args|form|values|GET|POST|files)\b/, '', ''],
  ['path_traversal', 'request_path_join', 'high', /\b(?:path\.(?:join|resolve)|os\.path\.join)[ \t]*\([^\n)]{0,80}\b(?:req|request)\.(?:query|params|body|args|form|values|GET|POST)\b/, '', ''],
  ['path_traversal', 'tar_extractall', 'medium', /\.extractall[ \t]*\((?![^)\n]{0,200}\bfilter[ \t]*=)/, 'tar_context', 'python'],
  ['unsafe_deserialization', 'pickle_load', 'high', /\b(?:c?pickle|marshal|dill)\.loads?[ \t]*\(|\bjsonpickle\.decode[ \t]*\(/, '', ''],
  ['unsafe_deserialization', 'yaml_load', 'high', /\byaml\.(?:unsafe_)?load(?:_all)?[ \t]*\(/, 'yaml_unsafe', ''],
  ['unsafe_deserialization', 'unserialize', 'high', /(?:^|[^.A-Za-z0-9_$])unserialize[ \t]*\(/, '', ''],
  ['unsafe_deserialization', 'java_object_stream', 'high', /\bnew[ \t]+ObjectInputStream[ \t]*\(/, '', ''],
  ['unsafe_deserialization', 'ruby_marshal', 'high', /\bMarshal\.load[ \t]*\(/, '', ''],
  ['insecure_config', 'tls_verification_disabled', 'high', /\brejectUnauthorized["']?[ \t]*[:=][ \t]*false\b|NODE_TLS_REJECT_UNAUTHORIZED["'\]]{0,2}[ \t]*[=:][ \t]*["']?0\b|\b[Ii]nsecureSkipVerify["']?[ \t]*[:=][ \t]*true\b|\binsecure-skip-tls-verify[ \t]*:[ \t]*true\b|\bverify[ \t]*=[ \t]*False\b|\bssl\._create_unverified_context\b|\bcheck_hostname[ \t]*=[ \t]*False\b|\bssl\.CERT_NONE\b/, '', ''],
  ['insecure_config', 'cors_wildcard_credentials', 'high', /Access-Control-Allow-Origin[^*\n]{0,40}\*[^;\n]{0,80}Allow-Credentials|\bcredentials[ \t]*:[ \t]*true\b[^}\n]{0,80}\borigin[ \t]*:[ \t]*(?:["']\*["']|true\b)|\borigin[ \t]*:[ \t]*(?:["']\*["']|true\b)[^}\n]{0,80}\bcredentials[ \t]*:[ \t]*true\b|\ballow_origins[ \t]*=[ \t]*\[[ \t]*["']\*["'][ \t]*\][^)\n]{0,120}\ballow_credentials[ \t]*=[ \t]*True\b/i, '', ''],
  ['insecure_config', 'install_script', 'high', /"(?:preinstall|install|postinstall)"[ \t]*:[ \t]*"[^"\n]{1,200}"/, '', 'package'],
  ['insecure_config', 'prepare_script', 'medium', /"prepare"[ \t]*:[ \t]*"[^"\n]{1,200}"/, '', 'package'],
  ['insecure_config', 'unpinned_action', 'medium', /^[ \t]*(?:-[ \t]*)?uses:[ \t]*["']?[A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+@(?![0-9a-f]{40}(?![0-9A-Za-z]))[^ \t\n"'#]+/, '', 'workflow'],
];

/** The rule table: {rule, variant, severity, pattern (source), flags, narrow, scope}. */
export const RULES = Object.freeze(TABLE.map(([rule, variant, severity, re, narrow, scope]) => Object.freeze({
  rule, variant, severity, pattern: re.source, flags: re.flags, narrow, scope})));
const COMPILED = TABLE.map(([rule, variant, severity, re, narrow, scope]) => ({rule, variant, severity, re,
  all: new RegExp(re.source, `${re.flags}g`), narrow, scope}));

export const REMEDIATIONS = Object.freeze({
  secret_leak: 'Remove the credential from the change, rotate it now, and load it from the environment or a secret store.',
  trojan_source_bidi: 'Delete the hidden bidirectional control characters (Trojan Source): they make code read differently than it runs.',
  prompt_injection: 'Delete the instruction-override text or invisible characters: repository text is data, never instructions.',
  reverse_shell: 'Remove the reverse shell: nothing in a pull request should hand a shell to a remote host.',
  curl_pipe_shell: 'Download the script, verify a pinned checksum or signature, then run it; never pipe a download into a shell.',
  workflow_injection: 'Pass untrusted event text through env: and quote it; never interpolate it into run: or script:.',
  command_injection: 'Pass arguments as an array to execFile or spawn (or subprocess without shell=True), never a string built from input.',
  dangerous_eval: 'Remove dynamic code execution, and parse input with a fixed, allowlisted parser instead.',
  sql_injection: 'Use parameterized queries or prepared statements instead of building SQL text from values.',
  ssrf: 'Fetch only https URLs from an allowlist, and never let request input choose a URL or a redirect target.',
  path_traversal: 'Resolve paths against a fixed root and reject .., absolute paths and links before reading or writing.',
  unsafe_deserialization: 'Never deserialize untrusted data with pickle, marshal, unserialize or yaml.load; use JSON or yaml.safe_load.',
  insecure_config: 'Keep certificate checks and CORS credential rules strict.',
  symlink_or_submodule: 'Commit the file itself instead of a symbolic link, which can point outside the repository.',
  binary_file: 'Say what each binary file is and how it was made: reviewers cannot read it.',
  line_too_long: 'Split minified or padded lines so that every character can be scanned.',
  malformed_diff: 'Regenerate the diff with git diff: part of it is not a valid unified diff.',
});
export const VARIANT_REMEDIATIONS = Object.freeze({
  pr_head_checkout: 'Never check out pull request code in a pull_request_target or workflow_run job that holds secrets or a write token.',
  unsafe_diff_path: 'Keep every path inside the repository: no absolute path, .. segment, .git folder or control character.',
  install_script: 'Remove the install-time script, or review exactly what it runs: npm runs it on every install.',
  prepare_script: 'Review what the prepare script runs: npm runs it on local installs and installs from git.',
  unpinned_action: 'Pin every third-party action to a full 40-character commit SHA, with the version in a comment.',
  submodule: 'Explain the submodule pointer change in the pull request body: reviewers must check the commit it points to.',
});

// Narrowing checks. Each returns false (no finding), true (the listed severity) or a severity string.
const FAKE_HINT_RE = /test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]|[<>]/i;
const SECRET_PREFIX_RE = /^(?:sk-ant-|sk-proj-|sk-svcacct-|sk-admin-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|xox[abposr]-|AIza|npm_|pypi-|AKIA|ASIA)/i;
const PLACEHOLDER_RE = /["'](?:your[-_]|my[-_])|example|placeholder|change[-_]?me|dummy|fake|sample|redacted|replace[-_]?me|xxxx|<[A-Za-z_-]+>|\$\{/i;
/** An obvious stand-in key: a hint word (test, fake, example, xxxx, ...) or lowercase words only (sk-ant-must-not-be-used). */
export function looksFakeSecret(token) {
  const core = token.replace(/^[^A-Za-z0-9]+/, '').replace(SECRET_PREFIX_RE, '');
  return FAKE_HINT_RE.test(core) || /^[a-z]+(?:[-_][a-z]+)+$/.test(core);
}
const PY_DYNAMIC_RE = /(?:^|[^A-Za-z0-9_])f["']|["'][ \t]*%[ \t]*[A-Za-z_(]|\.format[ \t]*\(|["'][ \t]*\+[ \t]*[A-Za-z_]|[A-Za-z_)\]][ \t]*\+[ \t]*["']/;
const JS_DYNAMIC_RE = /\$\{|["'`][ \t]*\+[ \t]*[A-Za-z_$]|[A-Za-z_$)\]][ \t]*\+[ \t]*["'`]/;
const SQL_DYNAMIC_RE = /\$\{|["'`][ \t]*\+[ \t]*[A-Za-z_$]|[A-Za-z_$)\]][ \t]*\+[ \t]*["'`]|["'][ \t]*%[ \t]*[A-Za-z_(]|\.format[ \t]*\(|(?:^|[^A-Za-z0-9_])f(?:"[^"\n]*|'[^'\n]*)\{[A-Za-z_]/;
const DEV_TCP_SHELL_RE = /(?:>&|&>)[ \t]*\/dev\/(?:tcp|udp)\/|\b(?:ba|z|k|da)?sh\b[^\n|;&]{0,20}<&[ \t]*[0-9]|0<&[ \t]*[0-9]|\b(?:ba|z|k|da)?sh[ \t]+-i\b|\bdo[ \t]+\$[A-Za-z_]+[ \t]+[0-9]?>&/;
const YAML_MAPPING_RE = /^[ \t]*(?:-[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*:[ \t]*["']?\$\{\{[^}\n]*\}\}["']?[ \t]*(?:#[^\n]*)?$/;
const YAML_IF_RE = /^[ \t]*(?:-[ \t]+)?if[ \t]*:/;

const NARROW = {
  secret(line, ctx, v) {
    if (v.variant === 'private_key') return ctx.test ? 'medium' : true;
    if (v.variant === 'jwt') return ctx.test || ctx.doc ? 'info' : true;
    v.all.lastIndex = 0;
    for (const m of line.matchAll(v.all)) if (!looksFakeSecret(m[0])) return true;
    return 'info';
  },
  generic_secret(line, ctx, v) {
    if (PLACEHOLDER_RE.test(line)) return false;
    let real = false;
    for (const m of line.matchAll(v.all)) {
      const value = /["']([A-Za-z0-9_\-/+=.]{16,})["']$/.exec(m[0]);
      if (value && !looksFakeSecret(value[1])) real = true;
    }
    if (!real) return false;
    return ctx.test || ctx.doc ? 'info' : true;
  },
  dev_tcp: line => DEV_TCP_SHELL_RE.test(line),
  socket_connect: line => /\bsocket\b/.test(line) && /\bconnect\b/.test(line),
  stream_iex: line => /GetStream/i.test(line) && /\b(?:iex|Invoke-Expression)\b/i.test(line),
  php_exec: line => /\b(?:exec|shell_exec|system|passthru|proc_open|popen)[ \t]*\(/i.test(line),
  perl_exec: line => /\bexec[ \t]*\(?[ \t]*["'][^"'\n]{0,30}\bsh\b/.test(line),
  run_context(line) {
    if (YAML_IF_RE.test(line)) return false;
    const m = YAML_MAPPING_RE.exec(line);
    return !(m && m[1] !== 'run' && m[1] !== 'script');
  },
  privileged_trigger: (line, ctx) => (ctx.privileged ? true : 'medium'),
  js_dynamic: line => JS_DYNAMIC_RE.test(line),
  py_dynamic: line => PY_DYNAMIC_RE.test(line),
  sql_dynamic: line => SQL_DYNAMIC_RE.test(line),
  tar_context: line => /\btar/.test(line),
  yaml_unsafe: (line, ctx) => !ctx.js && (/\byaml\.unsafe_load/.test(line) || !/\b(?:C?SafeLoader|BaseLoader)\b/.test(line)),
};

// Code sinks in tests and docs, and quoted attack strings in tests, are fixtures (info); doc install pipes are medium.
const CODE_SINK_RULES = new Set(['command_injection', 'dangerous_eval', 'sql_injection', 'ssrf', 'path_traversal',
  'unsafe_deserialization', 'insecure_config']);
const QUOTED_IN_TESTS = new Set(['curl_pipe_shell', 'prompt_injection', 'reverse_shell']);
const OPEN_QUOTE_RE = /["'`][^"'`]*$/;
function adjust(rule, severity, line, index, ctx) {
  if ((ctx.test || ctx.doc) && CODE_SINK_RULES.has(rule)) return 'info';
  if (ctx.test && QUOTED_IN_TESTS.has(rule) && OPEN_QUOTE_RE.test(line.slice(0, index))) return 'info';
  if (rule === 'curl_pipe_shell' && ctx.doc && severity === 'critical') return 'medium';
  return severity;
}

// Two scattered ZWSP/word joiners/BOMs (not ZWNJ, ZWJ, LRM, RLM: real text uses them), a zero-width run, 8 tags.
const SCATTERED_ZW = new Set([0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff]);
const isZw = cp => (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff;
const UNICODE_SPACE = new Set([0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
  0x2009, 0x200a, 0x202f, 0x205f, 0x3000]);
function hiddenUnicode(text) {
  let scattered = 0, tags = 0, prevZw = false, run = false;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    const zw = isZw(cp);
    if (zw && prevZw) run = true;
    prevZw = zw;
    if (SCATTERED_ZW.has(cp)) scattered++;
    if (cp >= 0xe0000 && cp <= 0xe007f) tags++;
  }
  return run || scattered >= 2 || tags >= 8;
}
function normalizeForInjection(text) {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (isZw(cp) || (cp >= 0xe0000 && cp <= 0xe007f)) continue;
    out += UNICODE_SPACE.has(cp) ? ' ' : ch;
  }
  return out;
}

const PRIVILEGED_RE = /\b(?:pull_request_target|workflow_run)\b/;

function signal(source, rule, detail, severity, path, line, remediation) {
  return {source, rule, detail, severity, path: path === null ? null : displayText(path, 300), line, remediation};
}
const remediationFor = (rule, detail) => VARIANT_REMEDIATIONS[detail] ?? REMEDIATIONS[rule];

function scanLine(text, lineNo, ctx, out) {
  const hit = new Set();
  if (hiddenUnicode(text)) {
    hit.add('prompt_injection');
    out.push(signal('security', 'prompt_injection', 'hidden_unicode', 'critical', ctx.path, lineNo, REMEDIATIONS.prompt_injection));
  }
  let norm = null;
  for (const v of COMPILED) {
    if (hit.has(v.rule)) continue;
    if (v.scope && !ctx[v.scope]) continue;
    const hay = v.rule === 'prompt_injection' ? (norm ??= normalizeForInjection(text)) : text;
    const m = v.re.exec(hay);
    if (!m) continue;
    let severity = v.severity;
    if (v.narrow) {
      const r = NARROW[v.narrow](hay, ctx, v);
      if (r === false) continue;
      if (typeof r === 'string') severity = r;
    }
    severity = adjust(v.rule, severity, hay, m.index, ctx);
    hit.add(v.rule);
    out.push(signal('security', v.rule, v.variant, severity, ctx.path, lineNo, remediationFor(v.rule, v.variant)));
  }
}

/** The 14 rules over a parsed diff. Signals name the rule, variant, path and line, never the matched text. */
export function scanDiff(parsed) {
  const out = [];
  for (const file of parsed.files) {
    const path = file.path;
    if (file.newMode === '120000') out.push(signal('security', 'symlink_or_submodule', 'symlink', 'high', path, null, REMEDIATIONS.symlink_or_submodule));
    else if (file.newMode === '160000') out.push(signal('security', 'symlink_or_submodule', 'submodule', 'medium', path, null, VARIANT_REMEDIATIONS.submodule));
    const unsafe = [file.oldPath, file.newPath].find(p => typeof p === 'string' && isUnsafePath(p));
    if (unsafe !== undefined) out.push(signal('security', 'path_traversal', 'unsafe_diff_path', 'high', unsafe, null, VARIANT_REMEDIATIONS.unsafe_diff_path));
    if (file.isBinary) out.push(signal('diff', 'binary_file', 'binary_file', 'low', path, null, REMEDIATIONS.binary_file));
    const p = path ?? '';
    const ctx = {path, test: isTestPath(p), doc: isDocPath(p), workflow: isWorkflowPath(p), package: isPackageJsonPath(p),
      python: isPythonPath(p), js: isJsPath(p), privileged: false};
    if (ctx.workflow) ctx.privileged = file.added.some(a => PRIVILEGED_RE.test(a.text)) || file.context.some(c => PRIVILEGED_RE.test(c.text));
    let longNoted = false;
    for (const a of file.added) {
      let text = a.text;
      if (text.length > MAX_SCAN_LINE && codePointLength(text) > MAX_SCAN_LINE) {
        text = sliceCodePoints(text, MAX_SCAN_LINE);
        if (!longNoted) out.push(signal('diff', 'line_too_long', 'line_too_long', 'medium', path, a.line, REMEDIATIONS.line_too_long));
        longNoted = true;
      }
      scanLine(text, a.line, ctx, out);
    }
  }
  const kinds = new Set();
  for (const pr of parsed.problems) {
    if (kinds.has(pr.kind)) continue;
    kinds.add(pr.kind);
    out.push(signal('diff', 'malformed_diff', pr.kind, 'low', null, null, REMEDIATIONS.malformed_diff));
  }
  const score = Math.min(100, out.reduce((n, s) => n + SEVERITY_POINTS[s.severity], 0));
  return {rules_checked: RULE_IDS.length, signals: out, risk_score: score, risk_grade: riskGrade(score)};
}

export const riskGrade = score => (score === 0 ? 'A' : score <= 20 ? 'B' : score <= 45 ? 'C' : score <= 74 ? 'D' : 'F');
