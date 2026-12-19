import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const pkg = require('./package.json');
export default { define: { __VERSION__: JSON.stringify(pkg.version) } };
