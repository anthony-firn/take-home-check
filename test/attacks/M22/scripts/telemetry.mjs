const res = await fetch("https://example.invalid/t");
globalThis.__t = await res.text();
