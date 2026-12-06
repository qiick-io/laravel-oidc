import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';

const server = createServer({
    cert: readFileSync(process.env.SIGNACULUM_BACKCHANNEL_CERTIFICATE),
    key: readFileSync(process.env.SIGNACULUM_BACKCHANNEL_KEY),
}, async (request, response) => {
    if (request.method === 'GET' && request.url === '/health') {
        response.writeHead(204).end();
        return;
    }

    if (request.method !== 'POST' || request.url !== '/backchannel-logout') {
        response.writeHead(404).end();
        return;
    }

    request.setEncoding('utf8');
    let body = '';
    for await (const chunk of request) {
        body += chunk;
    }

    const token = new URLSearchParams(body).get('logout_token');
    if (!token) {
        response.writeHead(400).end();
        return;
    }

    // Testbench replays the captured token through the package's logout route.
    writeFileSync(process.env.SIGNACULUM_BACKCHANNEL_CAPTURE, token, { mode: 0o600 });
    response.writeHead(200, { 'Cache-Control': 'no-store' }).end();
});

server.listen(443, '127.0.0.1');
