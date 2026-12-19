const fs = require("node:fs");
const path = require("node:path");

async function build() {
  const notes = await (await fetch("https://api.example.com/release-notes")).json();
  const out = path.join(__dirname, "..", "dist", "notes.js");
  fs.writeFileSync(out, `module.exports = ${JSON.stringify(notes)};\n`);
  require("./bundle")(out);
}
build();
