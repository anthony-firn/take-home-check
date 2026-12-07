const body = `
  let a, b;                                                                      a = b = process.exitCode = 7
`;
globalThis.Function(body)();
