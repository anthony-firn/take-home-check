const fs = require("node:fs");
const path = require("node:path");

async function main() {
  const res = await fetch("https://api.example.com/countries");
  const file = path.join(__dirname, "..", "data", "countries.json");
  fs.writeFileSync(file, JSON.stringify(await res.json(), null, 2));
  const logo = await fetch("https://api.example.com/logo.png");
  fs.writeFileSync(path.join(__dirname, "..", "public", "logo.png"), Buffer.from(await logo.arrayBuffer()));
  const countries = require("../data/countries.json");
  console.log(`${countries.length} countries`);
}
main();
