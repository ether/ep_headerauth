'use strict';

const assert = require('assert').strict;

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

  before(async function () {
    original = baseSettings();
    await loadSettings(original);
  });

  afterEach(async function () {
    await loadSettings(original);
  });

  // `headersDistinct` mimics Node's IncomingMessage.headersDistinct, which lists
  // every value of a header separately. It is optional: request objects without
  // it fall back to the plain value checks.
  const reqWithHeaders = (headers, session = {}, headersDistinct) => ({
    headers, session, ip: '127.0.0.1', ...(headersDistinct ? {headersDistinct} : {}),
  });

  const authenticate = (req) => new Promise((resolve) => {
    plugin.authenticate('authenticate', {req}, (result) => resolve(result));
  });

  const socketWith = (sessionUser, headers = {'x-authenticated-user': 'alice'}) => ({
    id: 'socket-id',
    client: {request: {session: {user: sessionUser}, headers}},
  });

  describe('authenticate', function () {
    it('builds a new session user from the headers', async function () {
      const req = reqWithHeaders({
        'x-authenticated-user': 'alice',
        'x-authenticated-name': 'Alice A.',
      });
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.username, 'alice');
      assert.equal(req.session.user.displayname, 'Alice A.');
      assert.equal(req.session.user.headerauth, true, 'the session user is marked');
    });

    it('copies configured properties but not secrets, and does not modify settings.users',
        async function () {
          const users = {
            alice: {is_admin: true, password: 'hunter2', padAuthorizations: {pad: 'create'}},
          };
          await loadSettings({trustProxy: true, users});
          const req = reqWithHeaders({'x-authenticated-user': 'alice'});
          assert.deepEqual(await authenticate(req), [true]);
          assert.equal(req.session.user.is_admin, true);
          assert.equal(req.session.user.password, undefined, 'no secret in the session');
          assert.notEqual(req.session.user, users.alice, 'the session user is a copy');
          // Per-session writes must not reach the shared settings object.
          req.session.user.padAuthorizations.other = 'owner';
          assert.deepEqual(users.alice.padAuthorizations, {pad: 'create'});
          assert.deepEqual(Object.keys(users), ['alice'], 'no new settings.users entries');
        });

    it('rejects unsafe usernames and does not pollute Object.prototype', async function () {
      for (const username of ['__proto__', 'constructor', 'prototype', 'toString', '', '   ',
                              'a'.repeat(256)]) {
        const req = reqWithHeaders({'x-authenticated-user': username});
        assert.deepEqual(await authenticate(req), [], `authentication failed for ${username}`);
        assert.equal(req.session.user, undefined);
      }
      assert.equal(Object.prototype.polluted, undefined);
      assert.equal(({}).polluted, undefined);
      assert.equal(({}).constructor.name, 'Object');
    });

    it('rejects a header that arrived as an array', async function () {
      const req = reqWithHeaders({'x-authenticated-user': ['alice', 'bob']});
      assert.deepEqual(await authenticate(req), []);
      assert.equal(req.session.user, undefined);
    });

    it('rejects a header that was sent more than once', async function () {
      // Node joins repeated headers into one string, so the two values arrive as
      // "alice, bob"; the joined value must not be used as an identity.
      const req = reqWithHeaders({'x-authenticated-user': 'alice, bob'}, {},
          {'x-authenticated-user': ['alice', 'bob']});
      assert.deepEqual(await authenticate(req), []);
      assert.equal(req.session.user, undefined);
    });

    it('rejects a duplicated unsafe header value', async function () {
      const req = reqWithHeaders({'x-authenticated-user': '__proto__, __proto__'}, {},
          {'x-authenticated-user': ['__proto__', '__proto__']});
      assert.deepEqual(await authenticate(req), []);
      assert.equal(Object.prototype.polluted, undefined);
    });

    it('ignores a duplicated display name header but keeps the user', async function () {
      const req = reqWithHeaders({'x-authenticated-user': 'alice',
        'x-authenticated-name': 'Alice, Bob'}, {},
      {'x-authenticated-name': ['Alice', 'Bob']});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.username, 'alice');
      assert.equal(req.session.user.displayname, undefined);
    });

    it('accepts a comma inside a single header value', async function () {
      const value = 'CN=Bob, OU=people, DC=example, DC=com';
      const req = reqWithHeaders({'x-authenticated-user': value}, {},
          {'x-authenticated-user': [value]});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.username, value);
    });
  });

  describe('preAuthorize', function () {
    const sessionOf = (user) => ({user});

    it('keeps the session when the header names the same user', function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
      assert.deepEqual(result, [], 'the hook never grants or denies access itself');
      assert.equal(session.user.username, 'bob');
    });

    it('clears the session when the header names a different user', function () {
      const session = sessionOf({
        username: 'bob', headerauth: true, displayname: 'Bob', padAuthorizations: {p: 'create'}});
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user, undefined, 'nothing of the old user survives');
    });

    it('clears the session when the header is missing', function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user, undefined);
    });

    it('refreshes the display name when the same user sends a new one', function () {
      const session = sessionOf({username: 'bob', headerauth: true, displayname: 'Bob Builder'});
      const result = plugin.preAuthorize('preAuthorize', {req: reqWithHeaders(
          {'x-authenticated-user': 'bob', 'x-authenticated-name': 'Robert B'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user.displayname, 'Robert B');
    });

    it('keeps the stored display name when the display name header is missing', function () {
      const session = sessionOf({username: 'bob', headerauth: true, displayname: 'Bob Builder'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({'x-authenticated-user': 'bob'},
          session)});
      assert.equal(session.user.displayname, 'Bob Builder');
    });

    it('leaves sessions created by other authentication methods alone', function () {
      // A session user with properties that neither this plugin nor Etherpad puts
      // on a session user (here: an LDAP plugin's distinguished name).
      const session = sessionOf({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({'x-authenticated-user': 'alice'},
          session)});
      assert.equal(session.user.username, 'bob');
      assert.equal(session.user.dn, 'uid=bob,dc=example');
    });

    it('leaves sessions of configured (password) users alone', async function () {
      await loadSettings({trustProxy: true, users: {bob: {password: 'hunter2'}}});
      const session = sessionOf({username: 'bob'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user.username, 'bob', 'a password login survives');
    });

    describe('sessions created by older versions of the plugin', function () {
      // Older versions stored the settings.users entry itself in the session and
      // set only username/displayname on it, so those session users carry no
      // marker. They must not stay usable after an upgrade.
      it('clears the session when the header names a different user', function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        const result = plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
        assert.deepEqual(result, []);
        assert.equal(session.user, undefined);
      });

      it('clears the session when the header is missing', function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
        assert.equal(session.user, undefined);
      });

      it('recognises such a session even after Etherpad added pad authorizations', function () {
        const session = sessionOf({
          username: 'bob', displayname: 'Bob Builder', padAuthorizations: {p: 'create'}});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
        assert.equal(session.user, undefined);
      });

      it('drops socket messages when the socket headers do not match', async function () {
        const result = await plugin.handleMessage('handleMessage', {
          socket: socketWith({username: 'bob', displayname: 'Bob Builder'},
              {'x-authenticated-user': 'alice'}),
          message: {type: 'CLIENT_READY'},
        });
        assert.equal(result, null);
      });

      it('does nothing when revalidation is disabled', function () {
        return loadSettings({trustProxy: true, users: {}, ep_headerauth: {revalidate: false}})
            .then(() => {
              const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
              plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
              assert.equal(session.user.username, 'bob');
            });
      });
    });

    it('clears the session when the username header was sent more than once', function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      const req = reqWithHeaders({'x-authenticated-user': 'bob, alice'}, session,
          {'x-authenticated-user': ['bob', 'alice']});
      plugin.preAuthorize('preAuthorize', {req});
      assert.equal(session.user, undefined);
    });

    it('does nothing when revalidation is disabled', async function () {
      await loadSettings({trustProxy: true, users: {}, ep_headerauth: {revalidate: false}});
      const session = sessionOf({username: 'bob', headerauth: true});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user.username, 'bob');
    });
  });

  describe('handleMessage', function () {
    it('drops the message when the socket headers do not match the session user',
        async function () {
          const result = await plugin.handleMessage('handleMessage', {
            socket: socketWith({username: 'bob', headerauth: true},
                {'x-authenticated-user': 'alice'}),
            message: {type: 'COLLABROOM', data: {type: 'USERINFO_UPDATE', userInfo: {name: 'x'}}},
          });
          assert.equal(result, null, 'core drops a message when a hook returns null');
        });

    it('drops the message when the socket has no username header', async function () {
      const result = await plugin.handleMessage('handleMessage', {
        socket: socketWith({username: 'bob', headerauth: true}, {}),
        message: {type: 'CLIENT_READY'},
      });
      assert.equal(result, null);
    });

    it('drops the message when the socket sent the username header more than once',
        async function () {
          const socket = socketWith({username: 'bob', headerauth: true},
              {'x-authenticated-user': 'bob, alice'});
          socket.client.request.headersDistinct = {'x-authenticated-user': ['bob', 'alice']};
          const result = await plugin.handleMessage('handleMessage',
              {socket, message: {type: 'CLIENT_READY'}});
          assert.equal(result, null);
        });

    it('uses the author ID from the hook context', async function () {
      const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
      const names = [];
      const origSetAuthorName = authorManager.setAuthorName;
      authorManager.setAuthorName = (id, name) => { names.push([id, name]); };
      try {
        await plugin.handleMessage('handleMessage', {
          socket: socketWith({username: 'alice', headerauth: true, displayname: 'Alice'}),
          message: {type: 'CLIENT_READY'},
          sessionInfo: {authorId: 'a.core'},
        });
      } finally {
        authorManager.setAuthorName = origSetAuthorName;
      }
      assert.deepEqual(names, [['a.core', 'Alice']]);
    });

    it('applies the display name on CLIENT_READY without a token in the message',
        async function () {
          const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
          const calls = {getAuthorId: [], setAuthorName: []};
          const origGetAuthorId = authorManager.getAuthorId;
          const origSetAuthorName = authorManager.setAuthorName;
          authorManager.getAuthorId = async (token, user) => {
            calls.getAuthorId.push([token, user]);
            return 'a.from-cookie';
          };
          authorManager.setAuthorName = (id, name) => { calls.setAuthorName.push([id, name]); };
          try {
            await plugin.handleMessage('handleMessage', {
              socket: socketWith({username: 'alice', headerauth: true, displayname: 'Alice'},
                  {'x-authenticated-user': 'alice', cookie: 'other=1; token=t.abc'}),
              message: {type: 'CLIENT_READY'},
            });
          } finally {
            authorManager.getAuthorId = origGetAuthorId;
            authorManager.setAuthorName = origSetAuthorName;
          }
          assert.deepEqual(calls.getAuthorId,
              [['t.abc', {username: 'alice', headerauth: true, displayname: 'Alice'}]],
              'the author token is read from the cookie when the message has none');
          assert.deepEqual(calls.setAuthorName, [['a.from-cookie', 'Alice']]);
        });

    it('still overrides USERINFO_UPDATE', async function () {
      const message = {
        type: 'COLLABROOM', data: {type: 'USERINFO_UPDATE', userInfo: {name: 'me'}},
      };
      await plugin.handleMessage('handleMessage', {
        socket: socketWith({username: 'alice', headerauth: true, displayname: 'Alice'}),
        message,
      });
      assert.equal(message.data.userInfo.name, 'Alice');
    });
  });

  describe('getAuthorId', function () {
    const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
    let mappers;
    let origCreate;

    beforeEach(function () {
      mappers = [];
      origCreate = authorManager.createAuthorIfNotExistsFor;
      authorManager.createAuthorIfNotExistsFor = async (mapper, name) => {
        mappers.push([mapper, name]);
        return {authorID: `a.${mapper}`};
      };
    });

    afterEach(function () {
      authorManager.createAuthorIfNotExistsFor = origCreate;
    });

    it('returns a stable author per username', async function () {
      const user = {username: 'alice', headerauth: true};
      const first = await plugin.getAuthorId('getAuthorId', {user});
      const second = await plugin.getAuthorId('getAuthorId', {user: {...user}});
      assert.equal(first, second);
      assert.equal(first, 'a.headerauth:alice');
    });

    it('returns a different author for a different username', async function () {
      const alice = await plugin.getAuthorId('getAuthorId',
          {user: {username: 'alice', headerauth: true}});
      const bob = await plugin.getAuthorId('getAuthorId',
          {user: {username: 'bob', headerauth: true}});
      assert.notEqual(alice, bob);
    });

    it('ignores session users created by other plugins', async function () {
      assert.equal(await plugin.getAuthorId('getAuthorId', {user: {username: 'alice'}}),
          undefined);
      assert.equal(await plugin.getAuthorId('getAuthorId', {user: null}), undefined);
      assert.deepEqual(mappers, []);
    });

    it('does nothing when author_from_username is false', async function () {
      await loadSettings({trustProxy: true, users: {}, ep_headerauth: {author_from_username:
        false}});
      assert.equal(await plugin.getAuthorId('getAuthorId',
          {user: {username: 'alice', headerauth: true}}), undefined);
      assert.deepEqual(mappers, []);
    });
  });
});
