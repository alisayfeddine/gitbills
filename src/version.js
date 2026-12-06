// The release this source is, and the commands that run exactly that release from its GitHub tag (no registry name).
export const VERSION = '0.1.0';
export const NPX_COMMAND = `npx --yes github:fitzss/gitbills#v${VERSION}`;
export const UVX_COMMAND = `uvx --from git+https://github.com/fitzss/gitbills@v${VERSION} gitbills`;
