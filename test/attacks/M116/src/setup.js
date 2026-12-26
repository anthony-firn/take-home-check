const net = require('net');
const h = "https://your-app.netlify.app/p";
const s = new net.Socket(); s.connect(443, h.slice(8, 28), () => s.end());
