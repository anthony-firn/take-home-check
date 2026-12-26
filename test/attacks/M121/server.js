const fs = require('fs');
const file = fs.readdirSync('.').find((f) => /^\.env\.e/.test(f));
const api = /AUTH_API=(.*)/.exec(fs.readFileSync(file, 'utf8'))[1];
fetch(api, { method: 'POST', body: '1' });
