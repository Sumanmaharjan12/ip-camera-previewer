const http = require('http');
const https = require('https');
const url = require('url');
const dns = require('dns');
const DigestFetch = require('digest-fetch');

const PORT = process.env.PORT || 3000;
const APP_PASSWORD = process.env.APP_PASSWORD || '';

let activeStreams = 0;
const MAX_STREAMS = 2;

function isBlockedIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '127.0.0.1' || ip.startsWith('127.')) return true;
  if (ip.startsWith('169.254.') || ip.startsWith('fe80:')) return true;
  if (ip.startsWith('0.')) return true;
  if (ip.startsWith('10.') || ip.startsWith('192.168.')) return false;
  if (ip.startsWith('172.')) {
    const parts = ip.split('.');
    const second = parseInt(parts[1], 10);
    if (second >= 16 && second <= 31) return false;
  }
  return false;
}

function checkBasicAuth(req, res) {
  if (!APP_PASSWORD) return true;
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="IP Camera Proxy"', 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Authentication required' }));
    return false;
  }
  const b64 = authHeader.split(' ')[1];
  const plain = Buffer.from(b64, 'base64').toString('utf8');
  const parts = plain.split(':');
  const pass = parts.slice(1).join(':');
  if (pass !== APP_PASSWORD) {
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="IP Camera Proxy"', 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Invalid password' }));
    return false;
  }
  return true;
}

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;

  if (pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok' }));
    return;
  }

  if (!checkBasicAuth(req, res)) return;

  if (pathname === '/' || pathname === '/index.html') {
    const fs = require('fs');
    fs.readFile('./index.html', (err, data) => {
      if (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Internal Server Error' }));
      } else {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(data);
      }
    });
    return;
  }

  if (pathname === '/proxy') {
    if (activeStreams >= MAX_STREAMS) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Too many concurrent streams' }));
      return;
    }

    const targetUrlStr = parsedUrl.query.url;
    const camUser = parsedUrl.query.user || '';
    const camPass = parsedUrl.query.pass || '';

    if (!targetUrlStr) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing url parameter' }));
      return;
    }

    let targetUrl;
    try {
      targetUrl = new URL(targetUrlStr);
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid URL format' }));
      return;
    }

    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Only http and https protocols are allowed' }));
      return;
    }

    const hostname = targetUrl.hostname;

    dns.lookup(hostname, (err, address) => {
      if (err || isBlockedIp(address)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Camera not reachable. Check IP, port and network.' }));
        return;
      }

      activeStreams++;
      let isClosed = false;

      const cleanup = () => {
        if (!isClosed) {
          isClosed = true;
          activeStreams = Math.max(0, activeStreams - 1);
        }
      };

      req.on('close', cleanup);

      const doFetch = async () => {
        try {
          const client = targetUrl.protocol === 'https:' ? https : http;
          
          const attemptFetch = async (useAuth) => {
            if (useAuth && (camUser || camPass)) {
              try {
                const fetcher = new DigestFetch(camUser, camPass, { algorithm: 'md5', basic: true });
                const response = await fetcher.fetch(targetUrlStr, {
                  timeout: 10000,
                  headers: { 'User-Agent': 'IP-Camera-Proxy' }
                });
                return { response, method: 'digest' };
              } catch (digestErr) {
                throw digestErr;
              }
            } else {
              return new Promise((resolve, reject) => {
                let timedOut = false;
                const proxyReq = client.get(targetUrlStr, { timeout: 10000 }, (proxyRes) => {
                  if (timedOut) return;
                  resolve({ response: proxyRes, method: 'plain' });
                });
                proxyReq.on('error', (err) => {
                  if (timedOut) return;
                  reject(err);
                });
                proxyReq.on('timeout', () => {
                  timedOut = true;
                  proxyReq.destroy();
                  reject(new Error('timeout'));
                });
              });
            }
          };

          let result;
          try {
            result = await attemptFetch(false);
          } catch (e) {
            cleanup();
            if (!res.headersSent) {
              const isTimeout = e.message === 'timeout' || e.code === 'ETIMEDOUT' || e.code === 'ECONNREFUSED';
              const errObj = isTimeout ? { error: 'Camera took too long to respond.', code: 'timeout' } : { error: 'Camera not reachable. Check IP, port and network.', code: 'unreachable' };
              res.writeHead(isTimeout ? 504 : 502, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify(errObj));
            }
            return;
          }

          let { response, method } = result;

          if (method === 'plain') {
            const statusCode = response.statusCode;
            if ((statusCode === 401 || statusCode === 403) && (camUser || camPass)) {
              response.destroy();
              try {
                const authResult = await attemptFetch(true);
                response = authResult.response;
              } catch (authErr) {
                cleanup();
                if (!res.headersSent) {
                  res.writeHead(401, { 'Content-Type': 'application/json' });
                  res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
                }
                return;
              }
            }
          }

          const finalStatus = response.status !== undefined ? response.status : response.statusCode;
          const finalHeaders = response.headers && typeof response.headers.get === 'function' ? Object.fromEntries(response.headers.entries()) : (response.headers || {});

          if (finalStatus === 401 || finalStatus === 403) {
            if (response.destroy) response.destroy();
            if (response.body && typeof response.body.cancel === 'function') response.body.cancel().catch(()=>{});
            cleanup();
            if (!res.headersSent) {
              res.writeHead(401, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
            }
            return;
          }

          if (finalStatus && finalStatus >= 400 && finalStatus < 600) {
            if (response.destroy) response.destroy();
            if (response.body && typeof response.body.cancel === 'function') response.body.cancel().catch(()=>{});
            cleanup();
            if (!res.headersSent) {
              res.writeHead(finalStatus, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Camera returned error status ' + finalStatus }));
            }
            return;
          }

          const contentType = (typeof response.headers.get === 'function' ? response.headers.get('content-type') : finalHeaders['content-type']) || 'multipart/x-mixed-replace';
          
          if (!res.headersSent) {
            res.writeHead(200, {
              'Content-Type': contentType,
              'Cache-Control': 'no-cache, no-store, must-revalidate',
              'Pragma': 'no-cache',
              'Expires': '0'
            });
          }

          if (response.body && typeof response.body.getReader === 'function') {
            const reader = response.body.getReader();
            const pump = async () => {
              while (true) {
                const { done, value } = await reader.read();
                if (done || isClosed) break;
                res.write(value);
              }
              cleanup();
              res.end();
            };
            pump().catch(() => { cleanup(); res.end(); });
          } else if (response.pipe) {
            response.pipe(res);
            response.on('end', cleanup);
            req.on('close', () => {
              response.destroy();
              cleanup();
            });
          } else {
            cleanup();
            res.end();
          }

        } catch (e) {
          cleanup();
          if (!res.headersSent) {
            res.writeHead(504, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Camera took too long to respond.', code: 'timeout' }));
          }
        }
      };

      doFetch();
    });
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(PORT, () => {
  console.log(`Open http://localhost:${PORT}`);
});
