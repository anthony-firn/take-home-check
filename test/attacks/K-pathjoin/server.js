const fs = require("fs"), path = require("path");
const logo = fs.readFileSync(path.join(__dirname, "assets", "logo.dat"));
const en = require(path.join(__dirname, "locales", "en.json"));
