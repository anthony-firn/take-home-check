const path = require('path');
const c = require(path.resolve(__dirname, 'build/c.js'));
module.exports = { plugins: [c] };
