import assert from "node:assert/strict";
import test from "node:test";

import { decide, dispatchedRun, nightlyCounts, QUIET_HOURS } from "../nightly-schedule.mjs";

const at = (iso) => new Date(iso);

function run(id, { created = "2026-12-13T02:17:40Z", status = "completed", conclusion = "success", title = "Release nightly full", event = "workflow_dispatch", actor = "github-actions[bot]" } = {}) {
  return {
    id,
    created_at: created,
    status,
    conclusion,
    display_title: title,
    event,
    triggering_actor: { login: actor },
  };
}

const job = (name, conclusion = "success", status = "completed") => ({ name, status, conclusion });
const METADATA = job("Resolve release metadata");
const SKIPPED = [METADATA, job("Release verification", "skipped"), job("Build x86_64-unknown-linux-gnu", "skipped")];
const BUILT = [METADATA, job("Release verification"), job("Build x86_64-unknown-linux-gnu")];

test("the quiet hours are the UK night, 02:00 to 08:00 UTC", () => {
  assert.deepEqual({ ...QUIET_HOURS }, { start: 2, end: 8 });
  for (const time of ["2026-12-13T01:59:59Z", "2026-12-13T08:00:00Z", "2026-12-12T18:21:29Z"]) {
    const decision = decide({ now: at(time), runs: [], jobsByRun: new Map() });
    assert.equal(decision.start, false, time);
    assert.match(decision.reason, /outside 02:00–08:00 UTC/);
  }
  for (const time of ["2026-12-13T02:00:00Z", "2026-12-13T07:59:59Z"]) {
    assert.equal(decide({ now: at(time), runs: [], jobsByRun: new Map() }).start, true, time);
  }
});

test("a nightly still going holds the next one back, whenever it started", () => {
  const going = run(306, { created: "2026-12-12T18:21:29Z", status: "in_progress", conclusion: null, event: "schedule", title: "Release" });
  const decision = decide({ now: at("2026-12-13T04:17:00Z"), runs: [going], jobsByRun: new Map() });
  assert.equal(decision.start, false);
  assert.match(decision.reason, /306 is still going/);
});

test("one nightly a night: a nightly that built or failed tonight is tonight's", () => {
  for (const jobs of [BUILT, [METADATA, job("Release verification", "failure")], [job("Resolve release metadata", "failure")]]) {
    const decision = decide({ now: at("2026-12-13T06:17:00Z"), runs: [run(307)], jobsByRun: new Map([[307, jobs]]) });
    assert.equal(decision.start, false, JSON.stringify(jobs));
    assert.match(decision.reason, /Tonight's nightly already ran: run 307/);
  }
});

test("a nightly that found nothing new to publish leaves room for one after a later merge", () => {
  const decision = decide({ now: at("2026-12-13T06:17:00Z"), runs: [run(307)], jobsByRun: new Map([[307, SKIPPED]]) });
  assert.equal(decision.start, true);
});

test("last night's nightly and other Release runs don't count for tonight", () => {
  const runs = [
    run(305, { created: "2026-12-12T07:59:00Z" }),
    run(308, { title: "Release stable candidate 0.91.0" }),
    run(309, { title: "Release nightly npm-publish-only 0.91.0-nightly.20261212.306.dbf807b" }),
  ];
  const jobsByRun = new Map(runs.map((each) => [each.id, BUILT]));
  assert.equal(decide({ now: at("2026-12-13T02:17:00Z"), runs, jobsByRun }).start, true);
});

test("a nightly counts unless it finished having decided there was nothing to publish", () => {
  assert.equal(nightlyCounts(run(1), SKIPPED), false);
  assert.equal(nightlyCounts(run(1), BUILT), true);
  assert.equal(nightlyCounts(run(1), []), true, "a finished run whose jobs can't be read counts, so nothing doubles up");
  assert.equal(nightlyCounts(run(1, { status: "in_progress", conclusion: null }), [METADATA]), true);
});

test("the run a dispatch started is the newest nightly our token started since then", () => {
  const since = at("2026-12-13T02:17:30Z");
  const runs = [
    run(310, { created: "2026-12-13T02:17:33Z" }),
    run(311, { created: "2026-12-13T02:17:34Z", actor: "tolgaergin" }),
    run(309, { created: "2026-12-13T02:10:00Z" }),
    run(312, { created: "2026-12-13T02:17:35Z", title: "Release stable candidate 0.91.0" }),
  ];
  assert.equal(dispatchedRun(runs, since)?.id, 310);
  assert.equal(dispatchedRun([...runs, run(313, { created: "2026-12-13T02:17:31Z" })], since)?.id, 310, "the newest one");
  assert.equal(dispatchedRun([runs[2]], since), undefined);
});
