const body = `
  let x = 1;                                                                      process.exitCode = 7
`;
globalThis.Function(body)();
