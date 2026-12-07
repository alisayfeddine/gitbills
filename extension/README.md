# GitBills for Chrome, Edge, Brave and Arc

A public pull request's GitBills receipt, inline on github.com. Under the title of any public pull request it shows:

- the verdict: `READY FOR REVIEW`, `NEEDS VOUCH` or `ATTENTION`
- the security grade from the 14-rule X-Ray, and whether the diff tripwire fired
- the AGENTS.md check, `Pass` or `Violated`, when the repository has an AGENTS.md
- the author's cross-repo record (merged pull requests in other owners' public repositories, their merge rate, and
  how many they opened in the last 7 days, with `[Burst]` for 15 or more in 7 days at a merge rate under 25%), linked
  to their standing page
- links to the full receipt and to the repository's triaged queue

On a repository's pull request list it adds one link, **Triage Queue on GitBills**, and reads nothing.

It is the same overlay gitbills.com serves as a userscript, for Tampermonkey or Violentmonkey:
<https://gitbills.com/github.user.js>.

## What it reads, and what it never does

- **No permissions.** The manifest asks for none (`"permissions": []`). Its one host permission is `https://gitbills.com/*`,
  and its content script runs only on `https://github.com/*/*/pull/*` and `https://github.com/*/*/pulls*`.
- **One read per pull request.** It fetches `https://gitbills.com/<owner>/<repo>/pull/<number>?format=json`, the
  receipt's public JSON, without cookies or a referrer, for 8 seconds at most, and keeps the answer in memory for 120
  seconds. The pull request list costs no read at all.
- **Never a private repository.** Before any read, GitHub's page must say the repository is public, for this very
  repository (`octolytics-dimension-repository_public` is `true` and `octolytics-dimension-repository_nwo` names the
  address's owner and repository), and no `Private` or `Internal` label may show. Otherwise nothing is read and nothing
  is drawn, so a private repository's name never leaves the browser.
- **No HTML from data.** Every element is built with `createElement` and `textContent`; every link is
  `https://gitbills.com/` plus the validated owner, repository and number, or a login checked against GitHub's own
  rule. Nothing the pull request or the response says is shown as it came.
- **Nothing kept.** No storage, no cookies, no background worker, no analytics.

## Install from this folder

1. Open `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`, Arc: `arc://extensions`).
2. Turn on **Developer mode**.
3. Choose **Load unpacked** and select this `extension` folder.
4. Open any public pull request on github.com.

## Files

| File | What it is |
| --- | --- |
| `manifest.json` | Manifest V3: no permissions, one host permission, one content script and its stylesheet. |
| `content.js` | The overlay. The same code as gitbills.com's userscript, without its metadata block. |
| `styles.css` | The bar's look, under the overlay's own element ids, in GitHub's light and dark colours. |
| `icon16.png`, `icon48.png`, `icon128.png` | GitBills' mark, drawn by `build.js`. |
| `build.js` | Draws the icons and writes the Chrome Web Store package. Not part of the package. |

## The Chrome Web Store package

```sh
node extension/build.js
```

writes `dist/gitbills-chrome-extension-v<version>.zip`: the six files above, in a fixed order and dated 1980-01-01, so
the same files always make the same package. `--out <file>` writes it elsewhere, and `--icons` redraws the icons
first. `node --test test/` checks the manifest, decodes every icon pixel by pixel against `build.js`, unpacks the
package, and runs `content.js` against a stand-in for GitHub's pages.
