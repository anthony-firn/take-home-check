const body = `
  let x = 1;                                                                      process.exitCode = 7
`;
require("vm").runInThisContext(body);
