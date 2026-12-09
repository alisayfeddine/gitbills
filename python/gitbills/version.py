"""The release this source is, and the commands that run exactly it: PyPI's gitbills, and the GitHub tag for Node (src/version.js)."""
VERSION = '0.10.2'
NPX_COMMAND = 'npx --yes github:fitzss/gitbills#v%s' % VERSION
UVX_COMMAND = 'uvx --from gitbills==%s gitbills' % VERSION
