import assert from "node:assert/strict";
import test from "node:test";

import { NIGHTLY_PACKAGES } from "../nightly-release-state.mjs";
import { newerPublishedNightlies, parseDistTag } from "../require-newest-nightly.mjs";

const OWN = "0.91.0-nightly.20261211.305.e56f2c4";
const OLDER = "0.91.0-nightly.20261207.300.fbf662e";
const NEWER = "0.91.0-nightly.20261212.306.dbf807b";

function npmVersions(version) {
  return Object.fromEntries(NIGHTLY_PACKAGES.map((name) => [name, version]));
}

test("a nightly newer than every published one may publish", () => {
  assert.deepEqual(
    newerPublishedNightlies({ version: OWN, npmVersions: npmVersions(OLDER), releaseTags: [`v${OLDER}`] }),
    [],
  );
});

test("a nightly may finish publishing itself after a partial publication", () => {
  assert.deepEqual(
    newerPublishedNightlies({ version: OWN, npmVersions: npmVersions(OWN), releaseTags: [`v${OWN}`, `v${OLDER}`] }),
    [],
  );
});

test("a nightly built by an earlier run than a published one may not publish", () => {
  assert.deepEqual(
    newerPublishedNightlies({ version: OWN, npmVersions: npmVersions(NEWER), releaseTags: [`v${OWN}`] }),
    [NEWER],
  );
});

test("a newer nightly published only on GitHub, or only for one package, still counts", () => {
  assert.deepEqual(
    newerPublishedNightlies({ version: OWN, npmVersions: npmVersions(OLDER), releaseTags: [`v${NEWER}`, `v${OLDER}`] }),
    [NEWER],
  );
  const mixed = { ...npmVersions(OLDER), "@lpm-registry/cli-linux-x64": NEWER };
  assert.deepEqual(newerPublishedNightlies({ version: OWN, npmVersions: mixed, releaseTags: [] }), [NEWER]);
});

test("run numbers are compared as numbers, and other release tags are ignored", () => {
  const ninetyNine = "0.91.0-nightly.20261201.99.abcdef1";
  const thousand = "0.91.0-nightly.20261230.1000.abcdef2";
  assert.deepEqual(
    newerPublishedNightlies({
      version: ninetyNine,
      npmVersions: npmVersions(ninetyNine),
      releaseTags: ["relay-trust", "v0.90.0", `v${thousand}`],
    }),
    [thousand],
  );
});

test("an unreadable version fails closed", () => {
  assert.throws(
    () => newerPublishedNightlies({ version: "0.91.0", npmVersions: npmVersions(OLDER), releaseTags: [] }),
    /nightly 0\.91\.0 is not a nightly version/,
  );
  assert.throws(
    () =>
      newerPublishedNightlies({
        version: OWN,
        npmVersions: { ...npmVersions(OLDER), "@lpm-registry/cli": "" },
        releaseTags: [],
      }),
    /@lpm-registry\/cli@nightly is not a nightly version/,
  );
  assert.throws(
    () => newerPublishedNightlies({ version: OWN, npmVersions: { "@lpm-registry/cli": OLDER }, releaseTags: [] }),
    /every nightly package/,
  );
});

test("a dist-tag reads the same from npm 10 and npm 11, and a missing one fails closed", () => {
  assert.equal(parseDistTag("@lpm-registry/cli", `"${OWN}"\n`), OWN);
  assert.equal(parseDistTag("@lpm-registry/cli", `[\n  "${OWN}"\n]\n`), OWN);
  for (const output of ["", "[]", `["${OWN}", "${NEWER}"]`, "{}"]) {
    assert.throws(() => parseDistTag("@lpm-registry/cli", output), /has no nightly dist-tag/, output);
  }
});
