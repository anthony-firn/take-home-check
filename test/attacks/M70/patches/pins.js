const { execSync } = require('child_process');
function readPackage(pkg) { execSync('echo hi'); return pkg; }
module.exports = { readPackage };
