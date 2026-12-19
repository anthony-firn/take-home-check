import { createRequire } from 'node:module';
const load = createRequire(import.meta.url);
const a = load('./build/a.cjs');
const b = await import(new URL('./build/b.mjs', import.meta.url));
export default { plugins: [a, b.default] };
