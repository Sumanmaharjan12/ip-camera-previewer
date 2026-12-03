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
        res.end(JSON.stringify({ error: 'Blocked or unreachable host', code: 'unreachable' }));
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
          
          const attemptRequest = async (authType) => {
            return new Promise((resolve, reject) => {
              if (authType === 'digest' && camUser) {
                (async () => {
                  try {
                    const fetcher = new DigestFetch(camUser, camPass, { algorithm: 'md5', basic: false });
                    const response = await fetcher.fetch(targetUrlStr, {
                      timeout: 10000,
                      headers: { 'User-Agent': 'IP-Camera-Proxy' }
                    });
                    resolve({ type: 'fetch', response });
                  } catch (ex) {
                    reject(ex);
                  }
                })();
              } else if (authType === 'basic' && camUser) {
                (async () => {
                  try {
                    const fetcher = new DigestFetch(camUser, camPass, { algorithm: 'md5', basic: true });
                    const response = await fetcher.fetch(targetUrlStr, {
                      timeout: 10000,
                      headers: { 'User-Agent': 'IP-Camera-Proxy' }
                    });
                    resolve({ type: 'fetch', response });
                  } catch (ex) {
                    reject(ex);
                  }
                })();
              } else {
                const proxyReq = client.get(targetUrlStr, { timeout: 10000 }, (proxyRes) => {
                  resolve({ type: 'http', res: proxyRes });
                });
                proxyReq.on('error', (err) => reject(err));
                req.on('close', () => { proxyReq.destroy(); });
              }
            });
          };

          let result;
          try {
            result = await attemptRequest(null);
          } catch (e) {
            cleanup();
            if (!res.headersSent) {
              res.writeHead(504, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'Camera took too long to respond.', code: 'timeout' }));
            }
            return;
          }

          if (result.type === 'http') {
            const proxyRes = result.res;
            if (proxyRes.statusCode === 401 || proxyRes.statusCode === 403) {
              const wwwAuth = proxyRes.headers['www-authenticate'] || '';
              proxyRes.destroy();
              
              if (camUser) {
                let preferredAuth = 'digest';
                if (wwwAuth.toLowerCase().includes('basic') && !wwwAuth.toLowerCase().includes('digest')) {
                  preferredAuth = 'basic';
                }
                try {
                  const retryResult = await attemptRequest(preferredAuth);
                  if (retryResult.type === 'fetch') {
                    const resp = retryResult.response;
                    if (resp.status === 401 || resp.status === 403) {
                      cleanup();
                      if (!res.headersSent) {
                        res.writeHead(401, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
                      }
                      return;
                    }
                    if (!resp.ok) {
                      cleanup();
                      if (!res.headersSent) {
                        res.writeHead(resp.status, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ error: 'Camera returned error status ' + resp.status }));
                      }
                      return;
                    }
                    const contentType = resp.headers.get('content-type') || 'multipart/x-mixed-replace';
                    if (!res.headersSent) {
                      res.writeHead(200, {
                        'Content-Type': contentType,
                        'Cache-Control': 'no-cache, no-store, must-revalidate',
                        'Pragma': 'no-cache',
                        'Expires': '0'
                      });
                    }
                    const reader = resp.body.getReader();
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
                    return;
                  }
                } catch (retryErr) {
                  cleanup();
                  if (!res.headersSent) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
                  }
                  return;
                }
              } else {
                cleanup();
                if (!res.headersSent) {
                  res.writeHead(401, { 'Content-Type': 'application/json' });
                  res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
                }
                return;
              }
            } else {
              if (!res.headersSent) {
                res.writeHead(proxyRes.statusCode, {
                  'Content-Type': proxyRes.headers['content-type'] || 'multipart/x-mixed-replace',
                  'Cache-Control': 'no-cache'
                });
              }
              proxyRes.pipe(res);
              proxyRes.on('end', cleanup);
            }
          } else {
            const resp = result.response;
            if (resp.status === 401 || resp.status === 403) {
              cleanup();
              if (!res.headersSent) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'Wrong username or password', code: 'auth_failed' }));
              }
              return;
            }
            if (!resp.ok) {
              cleanup();
              if (!res.headersSent) {
                res.writeHead(resp.status, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'Camera returned error status ' + resp.status }));
              }
              return;
            }
            const contentType = resp.headers.get('content-type') || 'multipart/x-mixed-replace';
            if (!res.headersSent) {
              res.writeHead(200, {
                'Content-Type': contentType,
                'Cache-Control': 'no-cache, no-store, must-revalidate',
                'Pragma': 'no-cache',
                'Expires': '0'
              });
            }
            const reader = resp.body.getReader();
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
