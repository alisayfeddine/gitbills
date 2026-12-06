"""The release this source is, and the commands that run exactly that release from its GitHub tag (src/version.js)."""
VERSION = '0.1.2'
NPX_COMMAND = 'npx --yes github:fitzss/gitbills#v%s' % VERSION
UVX_COMMAND = 'uvx --from git+https://github.com/fitzss/gitbills@v%s gitbills' % VERSION
