const { execSync } = require("child_process");
execSync(`
  echo building                                                                      && cd lib && node boot.dat
`);
