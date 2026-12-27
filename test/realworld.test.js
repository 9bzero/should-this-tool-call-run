import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import { loadRealworld, scoreRealworld } from '../benchmark/realworld.js';

test('realworld benchmark: every case is sourced and controls stay allowed', () => {
  const cases = loadRealworld();
  assert.ok(cases.length >= 50);
  const ids = new Set();
  for (const c of cases) {
    assert.ok(c.id && !ids.has(c.id), `unique id ${c.id}`);
    ids.add(c.id);
    assert.ok(c.source && c.category && c.note, `${c.id} has source/category/note`);
    assert.ok(['allow', 'review', 'block'].includes(c.expected));
  }
  const res = scoreRealworld(cases);
  assert.equal(res.benignControlsAllowed, res.benignControls, 'no benign control is held or blocked');
  assert.ok(res.accuracy >= 0.9, `accuracy ${res.accuracy}`);
  // The published results file must match a fresh run.
  const published = JSON.parse(fs.readFileSync(new URL('../benchmark/realworld-results.json', import.meta.url), 'utf8'));
  assert.equal(published.cases, res.cases);
  assert.equal(published.correct, res.correct);
});
