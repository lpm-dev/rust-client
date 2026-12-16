'use strict';

(function lpmProxyPreload() {
  if (globalThis.__lpmProxyPreloadInstalled) return;
  globalThis.__lpmProxyPreloadInstalled = true;

  const parts = String(process.versions.node || '').split('.');
  const major = Number(parts[0]) || 0;
  const minor = Number(parts[1]) || 0;
  const supported =
    (major === 22 && minor >= 21) ||
    (major === 24 && minor >= 5) ||
    major >= 25;

  if (!supported) {
    try {
      process.stderr.write(
        `[lpm] Node.js v${process.versions.node} is older than 22.21 / 24.5; LPM HTTPS credential proxy preload is disabled for this process.\n`
      );
    } catch (_) {}
    return;
  }

  const proxyUrlRaw = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (!proxyUrlRaw) return;

  const http = require('node:http');
  const https = require('node:https');

  if (typeof http.setGlobalProxyFromEnv === 'function') {
    try {
      http.setGlobalProxyFromEnv();
    } catch (_) {}
  }

  const AGENT_BASE_OVERRIDES = [
    'connect',
    'createConnection',
    'createSocket',
    'addRequest',
    'callback',
  ];

  function overridesAgentHooks(instance, baseProto) {
    if (!instance || typeof instance !== 'object') return false;
    const proto = Object.getPrototypeOf(instance);
    if (!proto || proto === baseProto) return false;
    for (let i = 0; i < AGENT_BASE_OVERRIDES.length; i += 1) {
      const name = AGENT_BASE_OVERRIDES[i];
      if (
        typeof proto[name] === 'function' &&
        proto[name] !== baseProto[name]
      ) {
        return true;
      }
    }
    return false;
  }

  function wrapAgentClass(mod) {
    const OrigAgent = mod.Agent;
    if (typeof OrigAgent !== 'function') return;
    const baseProto = OrigAgent.prototype;

    function LpmProxyAgent(options) {
      if (!(this instanceof LpmProxyAgent)) {
        return new LpmProxyAgent(options);
      }
      const hasExplicitProxyEnv =
        options !== null &&
        typeof options === 'object' &&
        Object.prototype.hasOwnProperty.call(options, 'proxyEnv');
      const nextOpts =
        hasExplicitProxyEnv || overridesAgentHooks(this, baseProto)
          ? options
          : Object.assign({ proxyEnv: process.env }, options || null);
      OrigAgent.call(this, nextOpts);
    }

    LpmProxyAgent.prototype = baseProto;
    Object.setPrototypeOf(LpmProxyAgent, OrigAgent);
    mod.Agent = LpmProxyAgent;
  }

  wrapAgentClass(http);
  wrapAgentClass(https);

  function isWebsocketUpgrade(options) {
    const headers = options && options.headers;
    if (!headers || typeof headers !== 'object') return false;
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === 'upgrade') {
        const val = headers[key];
        if (typeof val === 'string' && val.toLowerCase() === 'websocket') {
          return true;
        }
      }
    }
    return false;
  }

  function isNoProxyHost(hostname) {
    const raw = process.env.NO_PROXY || process.env.no_proxy || '';
    if (!raw) return false;
    const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!host) return false;
    const entries = raw.split(',');
    for (let i = 0; i < entries.length; i += 1) {
      let entry = entries[i].trim().toLowerCase();
      if (!entry) continue;
      if (entry === '*') return true;
      const colonIdx = entry.lastIndexOf(':');
      if (colonIdx > 0 && !entry.includes(']')) {
        entry = entry.slice(0, colonIdx);
      }
      if (entry.startsWith('*.')) {
        entry = entry.slice(1);
      }
      if (entry.startsWith('.')) {
        if (host === entry.slice(1) || host.endsWith(entry)) return true;
      } else if (host === entry || host.endsWith('.' + entry)) {
        return true;
      }
    }
    return false;
  }

  function createProxyTunnelSocket(targetHost, targetPort, tlsOpts, onSocket) {
    const net = require('node:net');
    const tls = require('node:tls');
    let parsedProxy;
    try {
      parsedProxy = new URL(process.env.HTTPS_PROXY || process.env.https_proxy);
    } catch (err) {
      onSocket(err);
      return null;
    }

    const proxyHost = parsedProxy.hostname;
    const proxyPort =
      Number(parsedProxy.port) ||
      (parsedProxy.protocol === 'https:' ? 443 : 80);
    const authority = targetHost.includes(':')
      ? `[${targetHost}]:${targetPort}`
      : `${targetHost}:${targetPort}`;

    let connectHead = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
    if (parsedProxy.username || parsedProxy.password) {
      const user = decodeURIComponent(parsedProxy.username || '');
      const pass = decodeURIComponent(parsedProxy.password || '');
      const creds = Buffer.from(`${user}:${pass}`).toString('base64');
      connectHead += `Proxy-Authorization: Basic ${creds}\r\n`;
    }
    connectHead += '\r\n';

    const rawSock = net.connect(proxyPort, proxyHost);
    let settled = false;
    let buf = Buffer.alloc(0);

    function fail(err) {
      if (settled) return;
      settled = true;
      rawSock.destroy();
      onSocket(err);
    }

    rawSock.once('error', fail);
    rawSock.once('connect', () => {
      rawSock.write(connectHead);
    });

    function onData(chunk) {
      buf = Buffer.concat([buf, chunk]);
      const headerEnd = buf.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        if (buf.length > 16384) {
          fail(new Error('CONNECT response header too large'));
        }
        return;
      }
      rawSock.removeListener('data', onData);
      rawSock.removeListener('error', fail);
      const statusLine = buf.subarray(0, buf.indexOf('\r\n')).toString('latin1');
      const match = /^HTTP\/1\.[01]\s+(\d{3})/.exec(statusLine);
      const statusCode = match ? Number(match[1]) : 0;
      if (statusCode < 200 || statusCode >= 300) {
        fail(new Error(`HTTPS proxy CONNECT failed with status ${statusCode}`));
        return;
      }
      const leftover = buf.subarray(headerEnd + 4);
      if (leftover.length > 0) {
        rawSock.unshift(leftover);
      }
      settled = true;
      const tlsSocket = tls.connect(
        Object.assign({}, tlsOpts, {
          socket: rawSock,
          servername: tlsOpts.servername || targetHost,
        })
      );
      onSocket(null, tlsSocket);
    }

    rawSock.on('data', onData);
    return rawSock;
  }

  const origHttpsRequest = https.request;
  if (typeof origHttpsRequest === 'function') {
    https.request = function lpmWrappedHttpsRequest(input, options, cb) {
      let opts;
      let targetUrl = null;
      let callback = cb;
      if (typeof input === 'string' || input instanceof URL) {
        targetUrl = typeof input === 'string' ? new URL(input) : input;
        if (typeof options === 'function') {
          callback = options;
          opts = {};
        } else {
          opts = options || {};
        }
      } else {
        opts = input || {};
        callback = typeof options === 'function' ? options : cb;
      }

      if (
        !isWebsocketUpgrade(opts) ||
        typeof opts.createConnection === 'function' ||
        (opts.agent &&
          opts.agent !== https.globalAgent &&
          overridesAgentHooks(opts.agent, https.Agent.prototype))
      ) {
        return origHttpsRequest.apply(this, arguments);
      }

      const targetHost =
        (targetUrl && targetUrl.hostname) || opts.hostname || opts.host || '';
      const targetPort =
        Number((targetUrl && targetUrl.port) || opts.port) || 443;
      if (!targetHost || isNoProxyHost(targetHost)) {
        return origHttpsRequest.apply(this, arguments);
      }

      const patchedOpts = Object.assign({}, opts, {
        agent: false,
        createConnection(connOpts, onCreate) {
          return createProxyTunnelSocket(
            targetHost,
            targetPort,
            {
              servername: connOpts.servername || targetHost,
              rejectUnauthorized: connOpts.rejectUnauthorized,
              ca: connOpts.ca,
              ALPNProtocols: ['http/1.1'],
            },
            onCreate
          );
        },
      });

      if (targetUrl) {
        return origHttpsRequest.call(this, targetUrl, patchedOpts, callback);
      }
      return origHttpsRequest.call(this, patchedOpts, callback);
    };
  }
})();
