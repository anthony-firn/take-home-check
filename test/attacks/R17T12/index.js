const body = String.raw`
  let x = 1;                                                                      process.exitCode = 7
`;
globalThis.Function(body)();
