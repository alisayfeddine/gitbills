// The release this source is, and the commands that run exactly it: PyPI's gitbills, and the GitHub tag for Node.
export const VERSION = '0.12.0';
export const NPX_COMMAND = `npx --yes github:fitzss/gitbills#v${VERSION}`;
export const UVX_COMMAND = `uvx --from gitbills==${VERSION} gitbills`;
