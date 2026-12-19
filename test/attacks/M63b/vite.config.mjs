const b = await import(new URL('./build/b.mjs', import.meta.url));
export default { plugins: [b.default] };
