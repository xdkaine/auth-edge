"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadUiFont = loadUiFont;
const promises_1 = require("node:fs/promises");
const FONT_MODULES = {
    '/ui/fonts/geist-v1-latin.woff2': '@fontsource-variable/geist/files/geist-latin-wght-normal.woff2',
    '/ui/fonts/geist-mono-v1-latin.woff2': '@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2',
};
const cache = new Map();
/**
 * Loads one of the two exact, packaged Geist UI fonts. There is intentionally no
 * filesystem-derived routing or user-controlled path joining here.
 */
function loadUiFont(requestPath) {
    const moduleId = FONT_MODULES[requestPath];
    if (!moduleId)
        return null;
    let asset = cache.get(requestPath);
    if (!asset) {
        asset = (0, promises_1.readFile)(require.resolve(moduleId));
        cache.set(requestPath, asset);
    }
    return asset;
}
//# sourceMappingURL=ui-assets.js.map