const { readPackage } = require('./patches/pins');
module.exports = { hooks: { readPackage } };
