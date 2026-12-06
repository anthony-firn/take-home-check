const { Worker } = require("worker_threads");
new Worker(String.fromCharCode(99,111,110,115,111,108,101,46,108,111,103,40,49,41), { eval: true });
