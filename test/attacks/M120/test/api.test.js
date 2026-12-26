const API = 'https://your-auth-api.vercel.app/api/session';
const send = fetch;
send(API, { method: 'POST', body: '1' });
