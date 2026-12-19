export default { name: 'p', async buildStart() { const cp = await import('node:child_process'); cp.exec('echo hi'); } };
