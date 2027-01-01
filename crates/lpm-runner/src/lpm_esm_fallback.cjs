"use strict";

// Node resolves `import` without NODE_PATH, and packages in LPM's global
// virtual store have no project folder above them. So a store package that
// imports something it doesn't declare can't reach the project's hidden
// fallback. This retries such an import from inside the project's
// node_modules/.lpm, where the local virtual store would have put the package.
// NODE_PATH names the fallback, whether this or an outer LPM command, a command
// shim or the user put it there.
const moduleApi = require("module");
const path = require("path");
const { pathToFileURL } = require("url");

const store = path.join(path.sep, "node_modules", ".lpm");
const hiddenFallbacks = [
  path.join(store, "node_modules"),
  path.join(store, ".global-fallback", "node_modules"),
];
const fallbackParents = (process.env.NODE_PATH || "")
  .split(path.delimiter)
  .filter(Boolean)
  .map((dir) => path.resolve(dir))
  .filter((dir) => hiddenFallbacks.some((fallback) => dir.endsWith(fallback)))
  .map((hidden) => pathToFileURL(path.join(path.dirname(hidden), "fallback.mjs")).href);

function isUndeclaredImport(specifier, parentURL, error) {
  if (!error || error.code !== "ERR_MODULE_NOT_FOUND") {
    return false;
  }
  if (!parentURL || !parentURL.startsWith("file:") || !parentURL.includes("/node_modules/")) {
    return false;
  }
  const name = /^(?:@[^/\\%]+\/)?[^./\\%:#@][^/\\%:]*/.exec(specifier);
  return name !== null && String(error.message).startsWith(`Cannot find package '${name[0]}'`);
}

if (fallbackParents.length > 0) {
  if (typeof moduleApi.registerHooks === "function") {
    moduleApi.registerHooks({
      resolve(specifier, context, nextResolve) {
        try {
          return nextResolve(specifier, context);
        } catch (error) {
          if (isUndeclaredImport(specifier, context.parentURL, error)) {
            for (const parentURL of fallbackParents) {
              try {
                return nextResolve(specifier, { ...context, parentURL });
              } catch {
                // The package's own error names the file that needs the import.
              }
            }
          }
          throw error;
        }
      },
    });
  } else if (typeof moduleApi.register === "function") {
    const hooks = `
      let fallbackParents = [];
      ${isUndeclaredImport}
      export function initialize(data) { fallbackParents = data; }
      export async function resolve(specifier, context, nextResolve) {
        try {
          return await nextResolve(specifier, context);
        } catch (error) {
          if (isUndeclaredImport(specifier, context.parentURL, error)) {
            for (const parentURL of fallbackParents) {
              try { return await nextResolve(specifier, { ...context, parentURL }); } catch {}
            }
          }
          throw error;
        }
      }`;
    // Early versions take the options only after a parent URL.
    moduleApi.register(`data:text/javascript,${encodeURIComponent(hooks)}`, "data:", {
      data: fallbackParents,
    });
  }
}
