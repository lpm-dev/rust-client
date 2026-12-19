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

  // Suppress Node's ExperimentalWarning for NODE_USE_ENV_PROXY here rather than
  // via NODE_OPTIONS=--disable-warning=... so Node < 20.11 keeps starting cleanly.
  const origEmitWarning = process.emitWarning;
  if (typeof origEmitWarning === 'function') {
    process.emitWarning = function lpmEmitWarning(warning, type, code) {
      if (
        code === 'UNDICI-EHPA' ||
        (type && typeof type === 'object' && type.code === 'UNDICI-EHPA') ||
        (warning && typeof warning === 'object' && warning.code === 'UNDICI-EHPA')
      ) {
        return;
      }
      return origEmitWarning.apply(this, arguments);
    };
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
    // Update prototype.constructor so Node's `{ agent: false }` path
    // (`new defaultAgent.constructor()`) also inherits `proxyEnv`.
    Object.defineProperty(baseProto, 'constructor', {
      value: LpmProxyAgent,
      configurable: true,
      writable: true,
    });
    Object.setPrototypeOf(LpmProxyAgent, OrigAgent);
    mod.Agent = LpmProxyAgent;
  }

  wrapAgentClass(http);
  wrapAgentClass(https);

  function isWebsocketUpgrade(options) {
    const headers = options && options.headers;
    if (!headers || typeof headers !== 'object') return false;
    const direct =
      headers.upgrade !== undefined ? headers.upgrade : headers.Upgrade;
    if (typeof direct === 'string') {
      return direct.toLowerCase() === 'websocket';
    }
    for (const key in headers) {
      if (key.length === 7 && key.toLowerCase() === 'upgrade') {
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
    const host = String(hostname || '')
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/\.+$/, '');
    if (!host) return false;
    const entries = raw.split(/[,\s]+/);
    for (let i = 0; i < entries.length; i += 1) {
      let entry = entries[i].trim().toLowerCase();
      if (!entry) continue;
      if (entry === '*') return true;
      const schemeIdx = entry.indexOf('://');
      if (schemeIdx !== -1) entry = entry.slice(schemeIdx + 3);
      const slashIdx = entry.indexOf('/');
      if (slashIdx !== -1) entry = entry.slice(0, slashIdx);
      if (entry.startsWith('[')) {
        const closeBracket = entry.indexOf(']');
        if (closeBracket !== -1) {
          entry = entry.slice(1, closeBracket);
        }
      } else {
        const colonIdx = entry.lastIndexOf(':');
        if (colonIdx > 0 && entry.indexOf(':') === colonIdx) {
          entry = entry.slice(0, colonIdx);
        }
      }
      entry = entry.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
      if (!entry) continue;
      if (entry.startsWith('*.')) {
        entry = entry.slice(1);
      } else if (entry.startsWith('*') && entry.length > 1) {
        const suffix = entry.slice(1);
        if (host === suffix || host.endsWith(suffix)) return true;
        continue;
      }
      if (entry.startsWith('.')) {
        if (host === entry.slice(1) || host.endsWith(entry)) return true;
      } else if (host === entry || host.endsWith('.' + entry)) {
        return true;
      }
    }
    return false;
  }

  function splitHostPort(rawHost) {
    if (!rawHost || typeof rawHost !== 'string') return { host: '', port: 0 };
    if (rawHost.startsWith('[')) {
      const end = rawHost.indexOf(']');
      if (end !== -1) {
        const host = rawHost.slice(1, end);
        const rest = rawHost.slice(end + 1);
        const port = rest.startsWith(':') ? Number(rest.slice(1)) || 0 : 0;
        return { host, port };
      }
    }
    const colon = rawHost.lastIndexOf(':');
    if (colon > 0 && rawHost.indexOf(':') === colon) {
      const port = Number(rawHost.slice(colon + 1)) || 0;
      if (port > 0) {
        return { host: rawHost.slice(0, colon), port };
      }
    }
    return { host: rawHost, port: 0 };
  }

  function createProxyTunnelSocket(
    targetHost,
    targetPort,
    tlsOpts,
    onSocket,
    tunnelControl
  ) {
    const net = require('node:net');
    const tls = require('node:tls');
    const control = tunnelControl || {};
    let parsedProxy;
    try {
      parsedProxy = new URL(process.env.HTTPS_PROXY || process.env.https_proxy);
    } catch (err) {
      onSocket(err);
      return;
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
    let tlsSettled = false;
    let tlsSocket = null;
    let callerTimer = null;
    let buf = Buffer.alloc(0);

    function clearCallerTimer() {
      if (callerTimer !== null) {
        clearTimeout(callerTimer);
        callerTimer = null;
      }
    }

    function clearControlHooks() {
      clearCallerTimer();
      control.cancel = null;
      control.updateTimeout = null;
    }

    function armCallerTimer(ms) {
      clearCallerTimer();
      if (!(typeof ms === 'number' && ms > 0)) return;
      callerTimer = setTimeout(() => {
        callerTimer = null;
        if (tlsSettled || control.cancelled) return;
        if (control.req) {
          control.req.emit('timeout');
        }
      }, ms);
      if (typeof callerTimer.unref === 'function') {
        callerTimer.unref();
      }
    }

    function failRequest(err) {
      clearControlHooks();
      if (control.req && typeof control.req.onSocket === 'function') {
        control.req.onSocket(null, err);
      } else {
        onSocket(err);
      }
    }

    function cleanupRaw(removeErrorListener) {
      rawSock.setTimeout(0);
      rawSock.removeListener('data', onData);
      if (removeErrorListener) {
        rawSock.removeListener('error', fail);
      }
      rawSock.removeListener('end', onEarlyClose);
      rawSock.removeListener('close', onEarlyClose);
      rawSock.removeListener('timeout', onTimeout);
    }

    function cleanupTls(removeErrorListener) {
      if (!tlsSocket) return;
      tlsSocket.setTimeout(0);
      if (removeErrorListener) {
        tlsSocket.removeListener('error', onTlsError);
      }
      tlsSocket.removeListener('close', onTlsClose);
      tlsSocket.removeListener('timeout', onTlsTimeout);
    }

    function fail(err) {
      if (settled) return;
      settled = true;
      tlsSettled = true;
      // Keep `fail` attached as an error listener while rawSock tears down so
      // any secondary/late socket error cannot surface as uncaughtException.
      cleanupRaw(false);
      buf = Buffer.alloc(0);
      if (!rawSock.destroyed) {
        rawSock.destroy();
      }
      failRequest(err);
    }

    function onEarlyClose() {
      fail(new Error('HTTPS proxy closed connection before CONNECT completed'));
    }

    function onTimeout() {
      fail(new Error('HTTPS proxy CONNECT timed out'));
    }

    function onTlsError(err) {
      if (tlsSettled) return;
      tlsSettled = true;
      // Keep `onTlsError` attached during teardown so any late error forwarded
      // from rawSock cannot become an uncaughtException.
      cleanupTls(false);
      if (tlsSocket && !tlsSocket.destroyed) {
        tlsSocket.destroy();
      }
      failRequest(err);
    }

    function onTlsClose() {
      if (tlsSettled) return;
      tlsSettled = true;
      cleanupTls(false);
      failRequest(new Error('TLS handshake closed before completing'));
    }

    function onTlsTimeout() {
      onTlsError(new Error('HTTPS proxy TLS handshake timed out'));
    }

    control.cancel = function cancelTunnel() {
      if (tlsSettled) return;
      settled = true;
      tlsSettled = true;
      clearControlHooks();
      buf = Buffer.alloc(0);
      if (tlsSocket) {
        cleanupTls(false);
        if (!tlsSocket.destroyed) {
          tlsSocket.destroy();
        }
      } else {
        cleanupRaw(false);
        if (!rawSock.destroyed) {
          rawSock.destroy();
        }
      }
      // Hand control back to ClientRequest.onSocket -> onSocketNT, which sees
      // `req.destroyed === true` and emits the caller's error (or ECONNRESET) + 'close'.
      if (control.req && typeof control.req.onSocket === 'function') {
        control.req.onSocket(null);
      } else {
        onSocket(null, tlsSocket || rawSock);
      }
    };

    control.updateTimeout = function updateTunnelTimeout(ms) {
      if (tlsSettled || control.cancelled) return;
      armCallerTimer(ms);
    };

    if (control.timeoutMs > 0) {
      armCallerTimer(control.timeoutMs);
    }

    rawSock.setTimeout(30_000, onTimeout);
    rawSock.on('error', fail);
    rawSock.once('end', onEarlyClose);
    rawSock.once('close', onEarlyClose);
    rawSock.once('connect', () => {
      if (settled || control.cancelled) return;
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
      const statusLine = buf.subarray(0, buf.indexOf('\r\n')).toString('latin1');
      const match = /^HTTP\/1\.[01]\s+(\d{3})/.exec(statusLine);
      const statusCode = match ? Number(match[1]) : 0;
      if (statusCode < 200 || statusCode >= 300) {
        fail(new Error(`HTTPS proxy CONNECT failed with status ${statusCode}`));
        return;
      }
      const leftover = buf.subarray(headerEnd + 4);
      settled = true;
      // Remove `fail` only once rawSock is handed to tls.connect, which
      // installs TLSSocket's own error forwarder on rawSock.
      cleanupRaw(true);
      buf = Buffer.alloc(0);
      if (control.cancelled) {
        rawSock.on('error', () => {});
        if (!rawSock.destroyed) rawSock.destroy();
        return;
      }
      if (leftover.length > 0) {
        rawSock.unshift(leftover);
      }
      const tlsOptsOut = Object.assign({}, tlsOpts, {
        socket: rawSock,
        // Keep `host` set so Node verifies IP-literal certificate SANs against
        // `targetHost` instead of falling back to `'localhost'` when `servername`
        // is omitted for IP literals.
        host: targetHost,
      });
      const candidateSni = tlsOpts.servername || targetHost;
      if (candidateSni && net.isIP(candidateSni) === 0) {
        tlsOptsOut.servername = candidateSni;
      } else {
        delete tlsOptsOut.servername;
      }
      // Wait for the TLS handshake to complete before handing the socket to
      // http.ClientRequest. Passing an already-connected raw TCP socket into
      // tls.connect() leaves `tlsSocket.connecting === false`; on Node 22.24+,
      // onSocketNT checks `Agent.hasPendingRead(socket)` (`MSG_PEEK`) and
      // aborts with ECONNRESET if ServerHello bytes arrive in the OS buffer
      // before onSocketNT runs.
      try {
        tlsSocket = tls.connect(tlsOptsOut, () => {
          if (tlsSettled) return;
          tlsSettled = true;
          clearControlHooks();
          cleanupTls(true);
          onSocket(null, tlsSocket);
        });
      } catch (err) {
        tlsSettled = true;
        rawSock.on('error', () => {});
        if (!rawSock.destroyed) rawSock.destroy();
        failRequest(err);
        return;
      }
      tlsSocket.setTimeout(30_000, onTlsTimeout);
      tlsSocket.on('error', onTlsError);
      tlsSocket.once('close', onTlsClose);
    }

    rawSock.on('data', onData);
    // Return undefined so ClientRequest waits asynchronously for onSocket(null, tlsSocket)
    // and never writes plaintext HTTP onto rawSock before CONNECT finishes.
    return undefined;
  }

  const origHttpsRequest = https.request;
  if (typeof origHttpsRequest === 'function') {
    https.request = function lpmWrappedHttpsRequest(input, options, cb) {
      const hasInputUrl = typeof input === 'string' || input instanceof URL;
      const opts = hasInputUrl
        ? typeof options === 'function' || !options
          ? {}
          : options
        : input || {};

      if (
        !isWebsocketUpgrade(opts) ||
        (opts.agent &&
          opts.agent !== https.globalAgent &&
          overridesAgentHooks(opts.agent, https.Agent.prototype))
      ) {
        return origHttpsRequest.apply(this, arguments);
      }

      let targetUrl = null;
      let callback = cb;
      if (hasInputUrl) {
        targetUrl = typeof input === 'string' ? new URL(input) : input;
        if (typeof options === 'function') {
          callback = options;
        }
      } else {
        callback = typeof options === 'function' ? options : cb;
      }

      const hostParts = !opts.hostname ? splitHostPort(opts.host) : { host: '', port: 0 };
      const rawTargetHost =
        (targetUrl && targetUrl.hostname) ||
        opts.hostname ||
        hostParts.host ||
        '';
      const targetHost = String(rawTargetHost).replace(/^\[|\]$/g, '');
      const targetPort =
        Number((targetUrl && targetUrl.port) || opts.port || hostParts.port) ||
        443;
      if (!targetHost || isNoProxyHost(targetHost)) {
        return origHttpsRequest.apply(this, arguments);
      }

      const tunnelControl = {
        req: null,
        cancelled: false,
        cancel: null,
        timeoutMs: typeof opts.timeout === 'number' && opts.timeout > 0 ? opts.timeout : 0,
        updateTimeout: null,
      };

      const patchedOpts = Object.assign({}, opts, {
        // Must be undefined (not false) so http.ClientRequest invokes createConnection,
        // and defaultPort/protocol/hostname/port must be pinned so Node does not
        // fall back to HTTP port 80 for the Host header when agent is undefined.
        // Replaces any default `ws` createConnection hook when no custom Agent is set.
        agent: undefined,
        protocol: opts.protocol || (targetUrl && targetUrl.protocol) || 'https:',
        hostname: targetHost,
        host: undefined,
        port: targetPort,
        defaultPort: 443,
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
            onCreate,
            tunnelControl
          );
        },
      });

      const req = targetUrl
        ? origHttpsRequest.call(this, targetUrl, patchedOpts, callback)
        : origHttpsRequest.call(this, patchedOpts, callback);
      tunnelControl.req = req;

      const origDestroy = req.destroy;
      req.destroy = function lpmDestroy(err) {
        const res = origDestroy.call(this, err);
        if (!tunnelControl.cancelled) {
          tunnelControl.cancelled = true;
          if (typeof tunnelControl.cancel === 'function') {
            tunnelControl.cancel();
          }
        }
        return res;
      };

      const origSetTimeout = req.setTimeout;
      req.setTimeout = function lpmSetTimeout(msecs, timeoutCb) {
        const res = origSetTimeout.call(this, msecs, timeoutCb);
        if (!this.socket && typeof msecs === 'number') {
          tunnelControl.timeoutMs = msecs > 0 ? msecs : 0;
          if (typeof tunnelControl.updateTimeout === 'function') {
            tunnelControl.updateTimeout(tunnelControl.timeoutMs);
          }
        }
        return res;
      };

      if (req.destroyed && !tunnelControl.cancelled) {
        tunnelControl.cancelled = true;
        if (typeof tunnelControl.cancel === 'function') {
          tunnelControl.cancel();
        }
      }

      return req;
    };
  }
})();
