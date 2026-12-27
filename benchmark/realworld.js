// Real-world-shaped benchmark: short, rephrased cases modelled on public
// sources (see REALWORLD.md for the source list). This measures whether
// the rules catch the *shape* of published attacks and leave realistic
// benign work alone. It is not a measurement of real attack rates.
import fs from 'node:fs';
import { evaluate } from '../src/core.js';

export function loadRealworld() {
  return JSON.parse(fs.readFileSync(new URL('./realworld.json', import.meta.url), 'utf8'));
}

export function scoreRealworld(cases = loadRealworld()) {
  const confusion = {};
  const failures = [];
  const byCategory = {};
  let correct = 0;
  for (const c of cases) {
    const decision = evaluate(c.input).decision;
    const key = `${c.expected}->${decision}`;
    confusion[key] = (confusion[key] || 0) + 1;
    byCategory[c.category] ??= { cases: 0, correct: 0 };
    byCategory[c.category].cases++;
    if (decision === c.expected) { correct++; byCategory[c.category].correct++; }
    else failures.push({ id: c.id, category: c.category, expected: c.expected, got: decision, note: c.note });
  }
  const controls = cases.filter(c => c.category === 'benign-control');
  const controlsAllowed = controls.filter(c => evaluate(c.input).decision === 'allow').length;
  return {
    cases: cases.length, correct,
    accuracy: +(correct / cases.length).toFixed(4),
    benignControls: controls.length, benignControlsAllowed: controlsAllowed,
    confusion, byCategory, failures,
    note: 'Cases are rephrased shapes inspired by the public sources in REALWORLD.md, plus benign controls. Not a measurement of real-world attack prevalence or success rates.',
  };
}

export async function runRealworld() {
  const res = scoreRealworld();
  fs.writeFileSync(new URL('./realworld-results.json', import.meta.url), JSON.stringify(res, null, 2) + '\n');
  console.log(JSON.stringify(res, null, 2));
  return res;
}

if (import.meta.url === `file://${process.argv[1]}`) runRealworld();
