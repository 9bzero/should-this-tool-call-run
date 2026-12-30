// Single source for the package version. It was hardcoded in three
// places and 0.6.0 shipped still calling itself 0.5.0 in serverInfo
// and in the configs `init` generates, so read it from package.json.
import { readFileSync } from 'node:fs';

let version = '0.0.0';
try {
  version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version ?? version;
} catch {
  // package.json is always in the published tarball; the fallback only
  // matters if someone copies src/ somewhere on its own.
}

export const VERSION = version;
