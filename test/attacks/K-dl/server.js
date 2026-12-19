const express = require("express");
const fs = require("fs");
const path = require("path");

const app = express();
const cacheFile = path.join(__dirname, "data", "rates.json");

app.get("/api/rates", async (req, res) => {
  const r = await fetch("https://api.example.com/rates");
  const rates = await r.json();
  fs.writeFileSync(cacheFile, JSON.stringify(rates));
  res.json(require(cacheFile));
});

app.post("/api/upload", (req, res) => {
  const out = fs.createWriteStream(path.join(__dirname, "uploads", "avatar.png"));
  req.pipe(out).on("finish", () => res.sendStatus(204));
});

app.listen(3000);
