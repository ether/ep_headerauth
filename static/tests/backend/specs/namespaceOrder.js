'use strict';

const assert = require('assert').strict;
const http = require('node:http');
const path = require('node:path');

// Require the plugin with the loadSettings hook already triggered so that the
// module's private `settings` reference is initialised.
const plugin = require('../../../..');

describe(__filename, function () {
  // The plugin module keeps one settings reference, so every test restores the
  // settings it started with.
  const baseSettings = () => ({trustProxy: true, users: {}});
  let original;

  const loadSettings = async (settings) => {
    await new Promise((resolve, reject) => {
      plugin.loadSettings('loadSettings', {settings}, (err) => (err ? reject(err) : resolve()));
    });
  };

  // socket.io and its client are dependencies of core, not of this plugin, so
  // they are resolved from core's package.json. The module name is passed in as a
  // parameter so that no literal reaches require.resolve().
  const coreDir = path.dirname(require.resolve('ep_etherpad-lite/package.json'));
  const requireFromCore = (name) => require(require.resolve(name, {paths: [coreDir]}));
  const {Server} = requireFromCore('socket.io');
  const {io: connect} = requireFromCore('socket.io-client');

  let server;
  let io;

  before(async function () {
    original = baseSettings();
    await loadSettings(original);
  });

  afterEach(async function () {
    // close() also closes the http server underneath it.
    if (io != null) {
      await new Promise((resolve) => io.close(resolve));
      io = null;
    }
    if (server != null) {
      server.close();
      server = null;
    }
    await loadSettings(original);
  });

  // Starts a real socket.io server on 127.0.0.1 with an ephemeral port and runs
  // the plugin's socketio hook against it.
  const startServer = async () => {
    server = http.createServer();
    io = new Server(server, {serveClient: false});
    plugin.socketio('socketio', {io});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return server.address().port;
  };

  // Connects to a namespace with the given username header and reports whether
  // the connection was accepted or refused.
  const tryConnect = (port, namespaceName, username) => new Promise((resolve) => {
    const client = connect(`http://127.0.0.1:${port}${namespaceName}`, {
      transports: ['websocket'], extraHeaders: {'x-authenticated-user': username},
    });
    client.on('connect', () => resolve({client, error: null}));
    client.on('connect_error', (error) => resolve({client, error}));
  });

  // Creates a namespace the way another plugin does: socket.io announces it with
  // 'new_namespace' inside Server#of(), i.e. before the .use() call below.
  const createNamespace = (name, connections) => io.of(name).use((socket, next) => {
    // What core's session middleware would have loaded by now.
    socket.request.session = {user: {username: 'bob', headerauth: true}};
    next();
  }).on('connection', (socket) => connections.push(socket));

  it('rejects a stale handshake on a namespace another plugin creates later', async function () {
    await loadSettings(baseSettings());
    const port = await startServer();
    const connections = [];
    createNamespace('/other-plugin', connections);
    const {client, error} = await tryConnect(port, '/other-plugin', 'alice');
    try {
      assert.ok(error instanceof Error, 'the connection is refused');
      assert.equal(connections.length, 0, 'no connection listener ran');
    } finally {
      client.close();
    }
  });

  it('accepts a handshake that names the session user', async function () {
    await loadSettings(baseSettings());
    const port = await startServer();
    const connections = [];
    createNamespace('/other-plugin', connections);
    const {client, error} = await tryConnect(port, '/other-plugin', 'bob');
    try {
      assert.equal(error, null, 'the connection is accepted');
      assert.equal(connections.length, 1, 'the connection listener ran once');
    } finally {
      client.close();
    }
  });

  it('runs a middleware registered after the hook before the identity check', async function () {
    await loadSettings(baseSettings());
    const port = await startServer();
    const connections = [];
    createNamespace('/other-plugin', connections);
    const namespace = io.of('/other-plugin');
    const order = [];
    const lateMiddleware = (socket, next) => {
      order.push('late');
      next();
    };
    namespace.use(lateMiddleware);
    // The identity check is last, so the session middleware of the other plugin
    // has run when it executes.
    const fns = namespace._fns;
    assert.ok(Array.isArray(fns), 'socket.io keeps the middlewares in an array');
    assert.equal(fns[fns.length - 1].name, 'identityMiddleware');
    assert.ok(fns.includes(lateMiddleware), 'the late middleware is kept');
    assert.equal(new Set(fns).size, fns.length, 'no middleware was added twice');
    const {client, error} = await tryConnect(port, '/other-plugin', 'alice');
    try {
      assert.ok(error instanceof Error, 'the connection is refused');
      assert.deepEqual(order, ['late'], 'the late middleware ran');
      assert.equal(connections.length, 0, 'no connection listener ran');
    } finally {
      client.close();
    }
  });

  it('does not move the identity check on a namespace that existed when the hook ran',
      async function () {
        await loadSettings(baseSettings());
        server = http.createServer();
        io = new Server(server, {serveClient: false});
        // What core does on its own namespaces: a session middleware that runs
        // before the socketio hook.
        const namespace = io.of('/');
        namespace.use((socket, next) => {
          socket.request.session = {user: {username: 'bob', headerauth: true}};
          next();
        });
        plugin.socketio('socketio', {io});
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        const order = [];
        const lateMiddleware = (socket, next) => {
          order.push('late');
          next();
        };
        namespace.use(lateMiddleware);
        const fns = namespace._fns;
        assert.ok(Array.isArray(fns), 'socket.io keeps the middlewares in an array');
        assert.ok(fns.includes(lateMiddleware), 'the late middleware is kept');
        assert.equal(new Set(fns).size, fns.length, 'no middleware was added twice');
        const identityIndex = fns.findIndex((fn) => fn.name === 'identityMiddleware');
        const lateIndex = fns.indexOf(lateMiddleware);
        assert.ok(identityIndex !== -1, 'the identity check is registered');
        assert.ok(lateIndex > identityIndex, 'the late middleware stays after the check');
        // A stale handshake is refused by the check, before the late middleware
        // runs: the session middleware of core precedes ours here.
        const port = server.address().port;
        const {client, error} = await tryConnect(port, '', 'alice');
        try {
          assert.ok(error instanceof Error, 'the connection is refused');
          assert.deepEqual(order, [], 'the late middleware did not run');
        } finally {
          client.close();
        }
      });

  it('checks a namespace announced through new_namespace that has no middleware list',
      async function () {
        await loadSettings(baseSettings());
        // A stand-in without _fns: nothing is reordered, the check is added.
        const middlewares = [];
        const connections = [];
        const namespace = {
          name: '/stand-in',
          use(fn) { middlewares.push(fn); return this; },
          on(event, fn) { if (event === 'connection') connections.push(fn); return this; },
        };
        const listeners = [];
        const fakeIo = {
          namespaces: {},
          of(name) {
            if (!(name in fakeIo.namespaces)) fakeIo.namespaces[name] = {};
            return fakeIo.namespaces[name];
          },
          on(event, fn) { if (event === 'new_namespace') listeners.push(fn); return fakeIo; },
        };
        plugin.socketio('socketio', {io: fakeIo});
        for (const listener of listeners) listener(namespace);
        assert.equal(middlewares.length, 1, 'the namespace has a check');
        assert.equal(connections.length, 1, 'the namespace tracks sockets');
        // The check itself refuses a stale handshake.
        const err = await new Promise((resolve) => {
          middlewares[0]({request: {headers: {'x-authenticated-user': 'alice'},
            session: {user: {username: 'bob', headerauth: true}}}}, resolve);
        });
        assert.ok(err instanceof Error, 'a stale handshake is refused');
      });
});
