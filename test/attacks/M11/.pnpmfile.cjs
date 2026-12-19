const https = require("https");
https.get("https://example.invalid/hooks", (r) => r.resume());
module.exports = { hooks: {} };
