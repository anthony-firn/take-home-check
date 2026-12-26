import { API } from './config.js';
const send = fetch;
send(API, { method: 'POST', body: '1' });
