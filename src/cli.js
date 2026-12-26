#!/usr/bin/env node
import fs from 'node:fs';import {evaluate,toMarkdown,toSarif,RULES} from './core.js';
const [cmd,...rest]=process.argv.slice(2);
const opt=(n,d)=>{const i=rest.indexOf(n);return i>=0?rest[i+1]:d};
if(cmd==='rules'){console.log(RULES.map(r=>`${r.id}\t${r.sev}\t${r.title}`).join('\n'));process.exit(0)}
if(cmd==='benchmark'){const {run}=await import('../benchmark/run.js');await run();process.exit(0)}
if(cmd!=='check'){console.log('Usage: should-this-tool-call-run check [file|-] [--policy policy.json] [--format json|markdown|sarif] [--fail-on block|review|never]\n       should-this-tool-call-run rules|benchmark');process.exit(cmd?2:0)}
const file=rest.find(a=>!a.startsWith('--')&&a!==opt('--policy')&&a!==opt('--format')&&a!==opt('--fail-on'));
const raw=!file||file==='-'?fs.readFileSync(0,'utf8'):fs.readFileSync(file,'utf8');
let input;try{input=JSON.parse(raw)}catch{input=raw}
const policy=opt('--policy')?JSON.parse(fs.readFileSync(opt('--policy'),'utf8')):{};
const r=evaluate(input,policy);const fmt=opt('--format','json');
console.log(fmt==='markdown'?toMarkdown(r):JSON.stringify(fmt==='sarif'?toSarif(r):r,null,2));
const fail=opt('--fail-on','block');
process.exit(fail==='never'?0:fail==='review'&&r.decision!=='allow'?1:r.decision==='block'?1:0);
