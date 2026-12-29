import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const pkg = JSON.parse(read('package.json'));

test('Dockerfile is a small non-root image with the CLI as entrypoint', () => {
  const dockerfile = read('Dockerfile');
  assert.match(dockerfile, /^FROM node:\d+-alpine$/m);
  assert.match(dockerfile, /^USER node$/m);
  assert.doesNotMatch(dockerfile, /^USER root$/m);
  assert.match(dockerfile, /ENTRYPOINT \["node", "\/app\/src\/cli\.js"\]/);
  assert.match(dockerfile, /^COPY src \.\/src$/m);
  assert.doesNotMatch(dockerfile, /^COPY \. \.$/m);
  const ignore = read('.dockerignore');
  assert.match(ignore, /^\.git$/m);
  assert.match(ignore, /^node_modules$/m);
});

test('SKILL.md frontmatter names this package', () => {
  const skill = read('SKILL.md');
  assert.match(skill, new RegExp('^---\\nname: ' + pkg.name + '$', 'm'));
  assert.match(skill, /^description: .{20,}$/m);
});

test('distribution docs describe the Docker mount and human steps', () => {
  const doc = read('docs/DISTRIBUTION.md');
  assert.match(doc, /docker build -t should-this-tool-call-run \./);
  assert.match(doc, /-v "\$PWD:\/scan:ro"/);
  assert.match(doc, /not published to any registry yet/);
  assert.match(doc, /skills\.sh/);
});

test('package files ship the distribution surface', () => {
  for (const f of ['Dockerfile', 'SKILL.md']) assert.ok(pkg.files.includes(f), f);
});

test('server.json matches the package and the standalone serve command', () => {
  const server = JSON.parse(read('server.json'));
  assert.match(server.name, /^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/);
  assert.ok(server.description.length >= 1 && server.description.length <= 100);
  assert.equal(server.version, pkg.version);
  assert.equal(pkg.mcpName, server.name);
  assert.equal(server.repository.url, 'https://github.com/9bzero/' + pkg.name);
  const [entry] = server.packages;
  assert.equal(entry.registryType, 'npm');
  assert.equal(entry.identifier, pkg.name);
  assert.equal(entry.version, pkg.version);
  assert.equal(entry.transport.type, 'stdio');
  assert.equal(entry.packageArguments[0].value, 'serve');
  assert.match(read('src/cli.js'), /proxy/);
});
