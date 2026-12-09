#!/usr/bin/env python3
"""Print the two one-time steps that let .github/workflows/release.yml publish `gitbills` to PyPI and npm with OIDC
trusted publishing (no stored credentials anywhere). This script changes nothing and sends nothing; with --check it only
asks the public registries whether the unscoped name `gitbills` is still free (two anonymous GET requests).

    python scripts/claim_npm_pypi_oneclick.py [--check]
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

OWNER, REPO, WORKFLOW, NAME = 'fitzss', 'gitbills', 'release.yml', 'gitbills'
REGISTRIES = (('PyPI', 'https://pypi.org/pypi/%s/json' % NAME), ('npm', 'https://registry.npmjs.org/%s' % NAME))

STEPS = f"""\
Claim the unscoped name `{NAME}` on PyPI and npm (one time), then every v* tag publishes both by itself. Until a
registry is switched on below, release.yml still tests, builds and uploads the packages on every v* tag, and skips
publishing there, so tagging never fails for want of a publisher.

Step 1 - PyPI: add a pending trusted publisher (no token, no first upload by hand)
  1. Sign in at https://pypi.org/manage/account/publishing/
  2. Under "Add a new pending publisher" choose GitHub and enter:
       PyPI Project Name:  {NAME}
       Owner:              {OWNER}
       Repository name:    {REPO}
       Workflow name:      {WORKFLOW}
       Environment name:   pypi
  3. In GitHub: Settings > Environments > New environment "pypi", with a required reviewer.
  4. In GitHub: Settings > Secrets and variables > Actions > Variables: GITBILLS_PUBLISH_PYPI = true
  The next tagged release creates the project and claims the name.

Step 2 - npm: publish 0.10.3 once from your machine, then switch to trusted publishing
  1. git clone https://github.com/{OWNER}/{REPO} && cd {REPO} && git checkout v0.10.3
  2. npm login --auth-type=web          (sign in with your browser passkey / WebAuthn)
  3. npm publish --access public --ignore-scripts   (approve the passkey prompt; this claims `{NAME}`)
  4. On https://www.npmjs.com/package/{NAME}/access add a Trusted Publisher:
       Provider: GitHub Actions   Organization or user: {OWNER}   Repository: {REPO}
       Workflow filename: {WORKFLOW}   Environment: npm
     then set "Publishing access" to require two-factor authentication and disallow token-based publishing.
  5. In GitHub: Settings > Environments > New environment "npm", with a required reviewer.
  6. In GitHub: Settings > Secrets and variables > Actions > Variables: GITBILLS_PUBLISH_NPM = true
  Also protect v* tags with a ruleset, so only maintainers can push a release tag.

Release from then on:
  git tag v0.10.3 && git push origin v0.10.3    (release.yml tests and builds without an OIDC token, then publishes
                                              those exact files to PyPI + npm with provenance; once PyPI serves the
                                              release, its mcp-registry job lists server.json as io.github.fitzss/gitbills
                                              in the MCP Registry, signed in with the workflow's GitHub OIDC identity)
PyPI's name is claimed: docs pin gitbills==X.Y.Z there. Until the npm name is yours, every doc and planted command for
Node installs the GitHub tag (github:fitzss/gitbills#v0.10.3), never the registry name.
"""


def check() -> int:
    free = True
    for label, url in REGISTRIES:
        req = urllib.request.Request(url, headers={'User-Agent': 'gitbills-claim-check', 'Accept': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=8) as res:
                data = json.loads(res.read(2_000_000).decode('utf-8', 'replace'))
                owner = data.get('info', {}).get('author') if label == 'PyPI' else (data.get('maintainers') or [{}])[0].get('name')
                print('%-4s  %s is taken (owner: %s)' % (label, NAME, owner or 'unknown'))
                free = False
        except urllib.error.HTTPError as e:
            if e.code == 404:
                print('%-4s  %s is free' % (label, NAME))
            else:
                print('%-4s  could not check (HTTP %d)' % (label, e.code))
        except (urllib.error.URLError, OSError, ValueError) as e:
            print('%-4s  could not check (%s)' % (label, e))
    return 0 if free else 1


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ('-h', '--help'):
        print(__doc__)
        return 0
    print(STEPS)
    return check() if '--check' in args else 0


if __name__ == '__main__':
    raise SystemExit(main())
