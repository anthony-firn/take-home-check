import { execa } from 'execa';
import fs from 'node:fs/promises';
import shell from 'shelljs';
const res = await fetch('https://api.example.com/schema.json');
const out = 'schema.json';
await fs.writeFile(out, await res.text());
await execa('npx', ['prettier', '--write', out]);
shell.exec('git add ' + out);
const fd = (await import('node:fs')).openSync('log.txt', 'a');
