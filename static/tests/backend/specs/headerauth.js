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

  // A session user of another authentication plugin: no marker from this plugin
  // and properties this plugin never writes.
  const foreignUser = () => ({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'});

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
            alice: {is_admin: true, readOnly: false, canCreate: true, password: 'hunter2',
              hash: 'abc', padAuthorizations: {pad: 'create'}, custom: 'x'},
          };
          await loadSettings({trustProxy: true, users});
          const req = reqWithHeaders({'x-authenticated-user': 'alice'});
          assert.deepEqual(await authenticate(req), [true]);
          assert.equal(req.session.user.is_admin, true);
          assert.equal(req.session.user.readOnly, false);
          assert.equal(req.session.user.canCreate, true);
          assert.equal(req.session.user.password, undefined, 'no secret in the session');
          assert.equal(req.session.user.hash, undefined, 'no secret in the session');
          // Only the documented core properties are copied; everything else in the
          // entry (including padAuthorizations) stays out of the session.
          assert.equal(req.session.user.padAuthorizations, undefined);
          assert.equal(req.session.user.custom, undefined);
          assert.notEqual(req.session.user, users.alice, 'the session user is a copy');
          // Per-session writes must not reach the shared settings object.
          req.session.user.is_admin = false;
          assert.equal(users.alice.is_admin, true);
          assert.deepEqual(Object.keys(users), ['alice'], 'no new settings.users entries');
        });

    it('rejects unsafe usernames and does not pollute Object.prototype', async function () {
      for (const username of ['__proto__',
        'constructor',
        'prototype',
        'toString',
        '',
        '   ',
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

    it('keeps the session when the header names the same user', async function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
      assert.deepEqual(result, [], 'the hook never grants or denies access itself');
      assert.equal(session.user.username, 'bob');
    });

    it('clears the session when the header names a different user', async function () {
      const session = sessionOf({
        username: 'bob',
        headerauth: true,
        displayname: 'Bob',
        padAuthorizations: {p: 'create'},
      });
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user, undefined, 'nothing of the old user survives');
    });

    it('clears the session when the header is missing', async function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user, undefined);
    });

    it('refreshes the display name when the same user sends a new one', async function () {
      const session = sessionOf({username: 'bob', headerauth: true, displayname: 'Bob Builder'});
      const result = plugin.preAuthorize('preAuthorize', {req: reqWithHeaders(
          {'x-authenticated-user': 'bob', 'x-authenticated-name': 'Robert B'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user.displayname, 'Robert B');
    });

    it('keeps the stored display name when the display name header is missing', async function () {
      const session = sessionOf({username: 'bob', headerauth: true, displayname: 'Bob Builder'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({'x-authenticated-user': 'bob'},
          session)});
      assert.equal(session.user.displayname, 'Bob Builder');
    });

    it('leaves sessions created by other authentication methods alone when no header arrives',
        async function () {
          // A session user with properties that neither this plugin nor Etherpad
          // puts on a session user (here: an LDAP plugin's distinguished name).
          const session = sessionOf({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'});
          plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
          assert.equal(session.user.username, 'bob');
          assert.equal(session.user.dn, 'uid=bob,dc=example');
        });

    it('clears any session when the header names a different user', async function () {
      // The header is the identity of record while revalidation is on, so a
      // session that names somebody else is removed whatever created it (this is
      // what closes stale sessions of users that are keys of settings.users).
      const session = sessionOf({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'});
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user, undefined);
    });

    it('keeps a foreign session when the header names the same user', async function () {
      const session = sessionOf({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'});
      plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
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
      it('clears the session when the header names a different user', async function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        const result = plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
        assert.deepEqual(result, []);
        assert.equal(session.user, undefined);
      });

      it('clears the session when the header is missing', async function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
        assert.equal(session.user, undefined);
      });

      it('recognises such a session after Etherpad added pad authorizations',
          async function () {
            const session = sessionOf({
              username: 'bob',
              displayname: 'Bob Builder',
              padAuthorizations: {p: 'create'},
            });
            plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
            assert.equal(session.user, undefined);
          });

      it('leaves such a session that carries readOnly and canCreate alone', async function () {
        // An older version stored only username/displayname for a user that is
        // not a key of settings.users, so those two properties mean another
        // authentication plugin wrote this session user.
        const session = sessionOf({username: 'bob', readOnly: true, canCreate: false});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
        assert.deepEqual(session.user, {username: 'bob', readOnly: true, canCreate: false},
            'the session is left alone');
      });

      it('keeps such a session with readOnly and canCreate unchanged for the same user',
          async function () {
            const session = sessionOf({username: 'bob', readOnly: true, canCreate: false});
            plugin.preAuthorize('preAuthorize',
                {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
            assert.deepEqual(session.user, {username: 'bob', readOnly: true, canCreate: false},
                'it is kept as it is');
            assert.equal(session.user.headerauth, undefined, 'it is not marked');
          });

      it('does not rebuild such a session whose username is unsafe', async function () {
        // The rebuild applies exactly what a fresh login requires, so a stored
        // session with a username this version would refuse is removed instead of
        // being kept alive.
        const properties = Object.getOwnPropertyNames(Object.prototype).length;
        for (const username of ['__proto__', 'constructor', 'toString']) {
          const session = sessionOf({username});
          plugin.preAuthorize('preAuthorize',
              {req: reqWithHeaders({'x-authenticated-user': username}, session)});
          assert.equal(session.user, undefined, username);
        }
        assert.equal(Object.getOwnPropertyNames(Object.prototype).length, properties,
            'Object.prototype is untouched');
      });

      it('does not rebuild such a session when trustProxy is off', async function () {
        await loadSettings({trustProxy: false, users: {}, ep_headerauth: {revalidate: true}});
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
        assert.equal(session.user, undefined, 'a login with this configuration is refused');
      });

      it('drops socket messages when the socket headers do not match', async function () {
        const result = await plugin.handleMessage('handleMessage', {
          socket: socketWith({username: 'bob', displayname: 'Bob Builder'},
              {'x-authenticated-user': 'alice'}),
          message: {type: 'CLIENT_READY'},
        });
        assert.equal(result, null);
      });

      it('does nothing when revalidation is disabled', async function () {
        await loadSettings({trustProxy: true, users: {}, ep_headerauth: {revalidate: false}});
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
        assert.equal(session.user.username, 'bob');
      });

      it('rebuilds such a session user when the header names the same user', async function () {
        // The user is not asked to log in again; the session user is replaced by
        // a freshly built one, so it gains the marker, loses what the old version
        // copied out of settings.users and uses the configuration as it is now.
        await loadSettings({trustProxy: true, users: {bob: {is_admin: true}}});
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder',
          password: 'hunter2', padAuthorizations: {p: 'create'}});
        const result = plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
        assert.deepEqual(result, []);
        assert.equal(session.user.headerauth, true, 'the rebuilt session user is marked');
        assert.equal(session.user.password, undefined, 'the copied secret is gone');
        assert.equal(session.user.is_admin, true, 'the current configuration is used');
        assert.equal(session.user.displayname, 'Bob Builder');
        assert.deepEqual(session.user.padAuthorizations, {p: 'create'},
            'the pad authorizations core stored survive');
      });

      it('marks a session user recognised by its shape', async function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
        assert.equal(session.user.headerauth, true);
        assert.equal(session.user.displayname, 'Bob Builder');
      });

      it('refreshes the display name while rebuilding', async function () {
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize', {req: reqWithHeaders(
            {'x-authenticated-user': 'bob', 'x-authenticated-name': 'Robert B'}, session)});
        assert.equal(session.user.headerauth, true);
        assert.equal(session.user.displayname, 'Robert B');
      });

      it('does not rebuild when revalidation is disabled', async function () {
        await loadSettings({trustProxy: true, users: {}, ep_headerauth: {revalidate: false}});
        const session = sessionOf({username: 'bob', displayname: 'Bob Builder'});
        plugin.preAuthorize('preAuthorize',
            {req: reqWithHeaders({'x-authenticated-user': 'bob'}, session)});
        assert.equal(session.user.headerauth, undefined);
      });
    });

    it('clears the session when the username header was sent more than once', async function () {
      const session = sessionOf({username: 'bob', headerauth: true});
      const req = reqWithHeaders({'x-authenticated-user': 'bob, alice'}, session,
          {'x-authenticated-user': ['bob', 'alice']});
      plugin.preAuthorize('preAuthorize', {req});
      assert.equal(session.user, undefined);
    });

    it('clears a foreign session when the header is present but unusable', async function () {
      // A header that is there but cannot be used names nobody, so it counts as
      // naming somebody else, whatever created the session. Only an absent
      // header leaves such a session alone (see above).
      for (const value of ['', 'a'.repeat(256), 'bo\x00b']) {
        const session = {user: foreignUser()};
        const req = reqWithHeaders({'x-authenticated-user': value}, session);
        assert.deepEqual(plugin.preAuthorize('preAuthorize', {req}), []);
        assert.equal(session.user, undefined, JSON.stringify(value));
      }
    });

    it('clears a foreign session when the header was sent more than once', async function () {
      const session = {user: foreignUser()};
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
                  {'x-authenticated-user': 'alice', 'cookie': 'other=1; token=t.abc'}),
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

    beforeEach(async function () {
      mappers = [];
      origCreate = authorManager.createAuthorIfNotExistsFor;
      authorManager.createAuthorIfNotExistsFor = async (mapper, name) => {
        mappers.push([mapper, name]);
        return {authorID: `a.${mapper}`};
      };
    });

    afterEach(async function () {
      authorManager.createAuthorIfNotExistsFor = origCreate;
    });

    it('returns a stable author per username', async function () {
      const user = {username: 'alice', headerauth: true};
      const first = await plugin.getAuthorId('getAuthorId', {user});
      const second = await plugin.getAuthorId('getAuthorId', {user: {...user}});
      assert.equal(first, second);
      // The mapper is "headerauth:" plus the SHA-256 hex digest of the username
      // (see the R1 test below for the length limit).
      assert.match(first, /^a\.headerauth:[0-9a-f]{64}$/);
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

  describe('author mapper keys', function () {
    const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
    let mappers;
    let origCreate;

    beforeEach(async function () {
      mappers = [];
      origCreate = authorManager.createAuthorIfNotExistsFor;
      authorManager.createAuthorIfNotExistsFor = async (mapper) => {
        mappers.push(mapper);
        return {authorID: `a.${mappers.length}`};
      };
    });

    afterEach(async function () {
      authorManager.createAuthorIfNotExistsFor = origCreate;
    });

    it('keeps the database key below the 100 character limit of the SQL backends',
        async function () {
          // ueberdb2's mysql, mssql and postgres drivers reject keys longer than
          // 100 characters; core stores the mapper as "mapper2author:<mapper>".
          const username = `CN=${'x'.repeat(232)}, DC=example, DC=com`;
          assert.equal(username.length, 255, 'the longest accepted username');
          await plugin.getAuthorId('getAuthorId', {user: {username, headerauth: true}});
          assert.equal(mappers.length, 1);
          assert.ok(`mapper2author:${mappers[0]}`.length < 100,
              `key is ${`mapper2author:${mappers[0]}`.length} characters long`);
          assert.match(mappers[0], /^headerauth:[0-9a-f]{64}$/);
        });

    it('is stable per username and case-sensitive', async function () {
      await plugin.getAuthorId('getAuthorId', {user: {username: 'Alice', headerauth: true}});
      await plugin.getAuthorId('getAuthorId', {user: {username: 'Alice', headerauth: true}});
      await plugin.getAuthorId('getAuthorId', {user: {username: 'alice', headerauth: true}});
      assert.equal(mappers.length, 3);
      assert.equal(mappers[0], mappers[1], 'the same username maps to the same mapper');
      assert.notEqual(mappers[0], mappers[2], 'usernames stay case-sensitive');
    });

    it('gives two usernames that share a prefix different mappers', async function () {
      await plugin.getAuthorId('getAuthorId', {user: {username: 'alice', headerauth: true}});
      await plugin.getAuthorId('getAuthorId', {user: {username: 'alice2', headerauth: true}});
      assert.notEqual(mappers[0], mappers[1]);
    });
  });

  describe('recognition of unmarked session users', function () {
    const sessionOf = (user) => ({user});

    it('treats a session user that still carries a password as its own', async function () {
      // Core's password login deletes the password from the session user, so such
      // a session was not created by it: an older version of this plugin stored
      // the settings.users entry itself.
      const session = sessionOf({username: 'admin', is_admin: true, password: 'hunter2'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user, undefined, 'a stale admin session does not survive');
    });

    it('treats the session of a configured user without a password as its own',
        async function () {
          await loadSettings({trustProxy: true, users: {admin: {is_admin: true}}});
          const session = sessionOf({username: 'admin', is_admin: true});
          plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
          assert.equal(session.user, undefined);
        });

    it('leaves the session of a configured user with a usable password alone',
        async function () {
          await loadSettings({trustProxy: true, users: {bob: {password: 'hunter2'}}});
          const session = sessionOf({username: 'bob'});
          plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
          assert.equal(session.user.username, 'bob');
        });

    it('leaves the session of a user configured with a hash alone', async function () {
      // Plugins such as ep_hash_auth configure a `hash` instead of a `password`.
      // Such a user may well have logged in with a password, so the session is
      // not treated as this plugin's own: without a header it survives.
      await loadSettings({trustProxy: true, users: {bob: {hash: 'abc123'}}});
      const session = sessionOf({username: 'bob'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user.username, 'bob');
    });

    it('keeps the messages of a hash-configured user when no header arrives', async function () {
      await loadSettings({trustProxy: true, users: {bob: {hash: 'abc123'}}});
      const socket = socketWith({username: 'bob'}, {});
      assert.equal(await plugin.handleMessage('handleMessage',
          {socket, message: {type: 'CLIENT_READY'}}), undefined);
      assert.equal(socket.client.request.session.user.username, 'bob');
    });

    it('removes the session of a hash-configured user when the header names another user',
        async function () {
          await loadSettings({trustProxy: true, users: {bob: {hash: 'abc123'}}});
          const session = sessionOf({username: 'bob'});
          plugin.preAuthorize('preAuthorize',
              {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
          assert.equal(session.user, undefined);
        });

    it('leaves an unmarked session user that carries is_admin alone without a header',
        async function () {
          // Another authentication plugin's session user for a username that is
          // not a key of settings.users.
          const session = sessionOf({username: 'bob', is_admin: true});
          plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
          assert.deepEqual(session.user, {username: 'bob', is_admin: true});
        });

    it('removes such a session when the header names another user', async function () {
      const session = sessionOf({username: 'bob', readOnly: true});
      const result = plugin.preAuthorize('preAuthorize',
          {req: reqWithHeaders({'x-authenticated-user': 'alice'}, session)});
      assert.deepEqual(result, []);
      assert.equal(session.user, undefined);
    });

    it('still recognises the legacy shape without a display name', async function () {
      const session = sessionOf({username: 'bob'});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user, undefined);
    });

    it('still recognises the legacy shape with pad authorizations', async function () {
      const session = sessionOf({username: 'bob', displayname: 'Bob Builder',
        padAuthorizations: {p: 'create'}});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user, undefined);
    });

    it('keeps the messages of such a session when no header arrives', async function () {
      const socket = socketWith({username: 'bob', readOnly: true}, {});
      assert.equal(await plugin.handleMessage('handleMessage',
          {socket, message: {type: 'CLIENT_READY'}}), undefined);
      assert.deepEqual(socket.client.request.session.user, {username: 'bob', readOnly: true});
    });

    it('does not treat a session user with other properties as its own', async function () {
      // No positive evidence and a shape that this plugin never produced: another
      // authentication plugin's session user. It is only removed when the header
      // positively names somebody else (tested above).
      const session = sessionOf({username: 'bob', dn: 'uid=bob,dc=example', groups: ['staff']});
      plugin.preAuthorize('preAuthorize', {req: reqWithHeaders({}, session)});
      assert.equal(session.user.username, 'bob');
    });
  });

  describe('socketio hook', function () {
    // Minimal stand-ins for a socket.io Server and its namespaces: only the parts
    // this plugin uses.
    const fakeNamespace = () => ({
      middlewares: [], connections: [],
      use(fn) { this.middlewares.push(fn); return this; },
      on(event, fn) { if (event === 'connection') this.connections.push(fn); return this; },
    });

    const fakeIo = (names = ['/', '/settings', '/pluginfw/installer']) => {
      const namespaces = {};
      const newNamespaceListeners = [];
      // Like socket.io's Server#of(): it creates the namespace when it does not
      // exist yet, so it never returns null.
      const of = (name) => {
        if (!(name in namespaces)) namespaces[name] = fakeNamespace();
        return namespaces[name];
      };
      const io = {
        namespaces, of,
        on(event, fn) {
          if (event === 'new_namespace') newNamespaceListeners.push(fn);
          return io;
        },
      };
      // Creates a namespace the way another plugin would and announces it.
      io.createNamespace = (name) => {
        const namespace = of(name);
        for (const fn of newNamespaceListeners) fn(namespace);
        return namespace;
      };
      return io;
    };

    const newSocket = (namespaceName, request) => ({
      request, nsp: {name: namespaceName}, sent: [], disconnected: [],
      emit(event, data) { this.sent.push([event, data]); },
      disconnect(remote) { this.disconnected.push(remote); },
      once(event, fn) { if (event === 'disconnect') this.onDisconnect = fn; },
    });

    // Runs the 'connection' listeners of the namespace, which socket.io calls
    // after every middleware has run.
    const connect = (io, socket) => {
      for (const listener of io.namespaces[socket.nsp.name].connections) listener(socket);
      return socket;
    };

    const connectSocket = (io, namespaceName, sessionID) => {
      const socket = newSocket(namespaceName, {sessionID});
      return connect(io, socket);
    };

    // Runs the middleware the plugin added last, the way socket.io would.
    const handshake = (namespace, socket) => new Promise((resolve) => {
      const fns = namespace.middlewares;
      fns[fns.length - 1](socket, (err) => resolve(err));
    });

    const socketRequest = (headers, user, sessionID = 'sess-1') => ({
      headers, session: {user}, sessionID,
    });

    beforeEach(async function () {
      await loadSettings(original);
    });

    it('checks every namespace Etherpad creates', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      for (const name of Object.keys(io.namespaces)) {
        assert.equal(io.namespaces[name].middlewares.length, 1, `${name} has a check`);
        assert.equal(io.namespaces[name].connections.length, 1, `${name} tracks sockets`);
      }
    });

    it('checks the namespaces that already exist when the hook runs', async function () {
      // A namespace of another plugin that was created before this hook ran.
      const io = fakeIo(['/']);
      const other = fakeNamespace();
      io._nsps = new Map([['/other-plugin', other]]);
      plugin.socketio('socketio', {io});
      assert.equal(other.middlewares.length, 1);
      assert.equal(other.connections.length, 1);
    });

    it('checks a namespace another plugin creates later', async function () {
      const io = fakeIo(['/']);
      plugin.socketio('socketio', {io});
      const namespace = io.createNamespace('/another-plugin');
      assert.equal(namespace.middlewares.length, 1);
      assert.equal(namespace.connections.length, 1);
      // The check is the same one: a stale handshake is rejected there too.
      const socket = {request: socketRequest({'x-authenticated-user': 'alice'},
          {username: 'bob', headerauth: true})};
      assert.ok(await handshake(namespace, socket) instanceof Error);
    });

    it('never adds the check to a namespace twice', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      plugin.socketio('socketio', {io});
      const namespace = io.createNamespace('/another-plugin');
      plugin.socketio('socketio', {io});
      for (const name of Object.keys(io.namespaces)) {
        assert.equal(io.namespaces[name].middlewares.length, 1, name);
        assert.equal(io.namespaces[name].connections.length, 1, name);
      }
      assert.equal(namespace.middlewares.length, 1);
    });

    it('does not fail with a socket.io that has no new_namespace event', async function () {
      const io = fakeIo(['/']);
      delete io.on;
      assert.doesNotThrow(() => plugin.socketio('socketio', {io}));
      assert.equal(io.namespaces['/'].middlewares.length, 1);
    });

    it('accepts a handshake that names the session user', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = {request: socketRequest({'x-authenticated-user': 'bob'},
          {username: 'bob', headerauth: true})};
      assert.equal(await handshake(io.namespaces['/settings'], socket), undefined);
    });

    it('rejects a handshake whose header names another user', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = {request: socketRequest({'x-authenticated-user': 'alice'},
          {username: 'bob', headerauth: true})};
      const err = await handshake(io.namespaces['/settings'], socket);
      assert.ok(err instanceof Error, 'the connection is rejected');
    });

    it('rejects a handshake without a username header', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = {request: socketRequest({}, {username: 'bob', headerauth: true})};
      assert.ok(await handshake(io.namespaces['/'], socket) instanceof Error);
    });

    it('rejects a handshake whose username header was sent more than once', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const request = socketRequest({'x-authenticated-user': 'bob, alice'},
          {username: 'bob', headerauth: true});
      request.headersDistinct = {'x-authenticated-user': ['bob', 'alice']};
      assert.ok(await handshake(io.namespaces['/pluginfw/installer'], {request}) instanceof Error);
    });

    it('accepts a handshake of a session user another plugin wrote without a header',
        async function () {
          const io = fakeIo();
          plugin.socketio('socketio', {io});
          const socket = {request: socketRequest({}, {username: 'bob', readOnly: true})};
          assert.equal(await handshake(io.namespaces['/'], socket), undefined);
        });

    it('rejects a foreign session on socket.io when the header names another user',
        async function () {
          // Same rule as preAuthorize: the header is the identity of record while
          // revalidation is on, whatever created the session.
          const io = fakeIo();
          plugin.socketio('socketio', {io});
          for (const name of Object.keys(io.namespaces)) {
            const socket = {request: socketRequest({'x-authenticated-user': 'alice'},
                {username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'})};
            assert.ok(await handshake(io.namespaces[name], socket) instanceof Error, name);
          }
        });

    it('rejects a foreign session on socket.io when the header is unusable', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      for (const value of ['', 'a'.repeat(256)]) {
        const socket = {request: socketRequest({'x-authenticated-user': value}, foreignUser())};
        assert.ok(await handshake(io.namespaces['/settings'], socket) instanceof Error, value);
      }
      const request = socketRequest({'x-authenticated-user': 'bob, alice'}, foreignUser());
      request.headersDistinct = {'x-authenticated-user': ['bob', 'alice']};
      assert.ok(await handshake(io.namespaces['/'], {request}) instanceof Error);
    });

    it('accepts handshakes of sessions that are not ours', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = {request: socketRequest({}, {username: 'bob', dn: 'uid=bob'})};
      assert.equal(await handshake(io.namespaces['/settings'], socket), undefined);
      const anonymous = {request: socketRequest({}, undefined)};
      assert.equal(await handshake(io.namespaces['/settings'], anonymous), undefined);
    });

    it('does nothing when revalidation is disabled', async function () {
      await loadSettings({trustProxy: true, users: {}, ep_headerauth: {revalidate: false}});
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      // No middleware and no tracking: every handshake is accepted, as documented.
      for (const name of Object.keys(io.namespaces)) {
        assert.equal(io.namespaces[name].middlewares.length, 0, name);
        assert.equal(io.namespaces[name].connections.length, 0, name);
      }
    });

    it('closes a socket whose session is loaded only after our middleware ran',
        async function () {
          // A namespace another plugin creates later: socket.io emits
          // 'new_namespace' synchronously inside Server#of(), so our middleware is
          // the first one on that namespace and the session middleware of that
          // plugin runs after it. The handshake therefore sees no session at all
          // and cannot be checked there; the 'connection' listener can.
          const io = fakeIo();
          plugin.socketio('socketio', {io});
          const socket = newSocket('/', {headers: {'x-authenticated-user': 'alice'}});
          assert.equal(await handshake(io.namespaces['/'], socket), undefined,
              'the middleware has nothing to check yet');
          // The other plugin's middleware loads the session afterwards.
          socket.request.session = {user: {username: 'bob', headerauth: true}};
          connect(io, socket);
          assert.deepEqual(socket.sent, [['message', {accessStatus: 'deny'}]]);
          assert.deepEqual(socket.disconnected, [true], 'the socket is closed');
        });

    it('keeps and tracks a socket whose session is loaded after our middleware ran',
        async function () {
          const io = fakeIo();
          plugin.socketio('socketio', {io});
          const socket = newSocket('/', {
            headers: {'x-authenticated-user': 'bob'},
            sessionID: 'sess-9',
          });
          assert.equal(await handshake(io.namespaces['/'], socket), undefined);
          socket.request.session = {user: {username: 'bob', headerauth: true}};
          connect(io, socket);
          assert.deepEqual(socket.disconnected, [], 'the connection is kept');
          // It is tracked like any other: an HTTP request that shows the identity
          // changed closes it.
          const req = {
            headers: {'x-authenticated-user': 'alice'},
            ip: '127.0.0.1',
            sessionID: 'sess-9',
            session: {user: {username: 'bob', headerauth: true}},
          };
          plugin.preAuthorize('preAuthorize', {req});
          assert.deepEqual(socket.disconnected, [true], 'the socket was tracked');
        });

    it('closes the sockets of a session whose HTTP identity changed', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const padSocket = connectSocket(io, '/', 'sess-1');
      const adminSocket = connectSocket(io, '/settings', 'sess-1');
      const otherSocket = connectSocket(io, '/', 'sess-2');
      const req = {headers: {'x-authenticated-user': 'alice'}, ip: '127.0.0.1', sessionID: 'sess-1',
        session: {user: {username: 'bob', headerauth: true}}};
      plugin.preAuthorize('preAuthorize', {req});
      assert.deepEqual(padSocket.sent, [['message', {accessStatus: 'deny'}]]);
      assert.deepEqual(padSocket.disconnected, [true]);
      // The admin namespace has no 'message' event, so it is only disconnected.
      assert.deepEqual(adminSocket.sent, []);
      assert.deepEqual(adminSocket.disconnected, [true]);
      assert.deepEqual(otherSocket.sent, [], 'another session is untouched');
      assert.deepEqual(otherSocket.disconnected, []);
    });

    it('closes the sockets of a session that lost its header', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = connectSocket(io, '/', 'sess-1');
      const req = {headers: {}, ip: '127.0.0.1', sessionID: 'sess-1',
        session: {user: {username: 'bob', headerauth: true}}};
      plugin.preAuthorize('preAuthorize', {req});
      assert.deepEqual(socket.disconnected, [true]);
    });

    it('does not lose a newer socket when an older one disconnects late', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const oldSocket = connectSocket(io, '/', 'sess-1');
      // An HTTP request closes the sockets of this session and removes its entry.
      // A fresh request object each time: preAuthorize deletes session.user.
      const mismatch = () => ({headers: {'x-authenticated-user': 'alice'}, ip: '127.0.0.1',
        sessionID: 'sess-1', session: {user: {username: 'bob', headerauth: true}}});
      plugin.preAuthorize('preAuthorize', {req: mismatch()});
      assert.deepEqual(oldSocket.disconnected, [true]);
      // The same session id connects again (the session itself was not replaced).
      const newSocket = connectSocket(io, '/', 'sess-1');
      // The old socket's disconnect event arrives now; it must not remove the new
      // socket from the map.
      oldSocket.onDisconnect();
      plugin.preAuthorize('preAuthorize', {req: mismatch()});
      assert.deepEqual(newSocket.disconnected, [true], 'the new socket is still tracked');
    });

    it('stops tracking a socket that disconnected', async function () {
      const io = fakeIo();
      plugin.socketio('socketio', {io});
      const socket = connectSocket(io, '/', 'sess-1');
      socket.onDisconnect();
      const req = {headers: {'x-authenticated-user': 'alice'}, ip: '127.0.0.1',
        sessionID: 'sess-1', session: {user: {username: 'bob', headerauth: true}}};
      plugin.preAuthorize('preAuthorize', {req});
      assert.deepEqual(socket.disconnected, [], 'a closed socket is not touched again');
    });
  });

  describe('dropped messages', function () {
    const deniedSocket = (sessionUser, headers) => ({
      id: 'socket-id', nsp: {name: '/'}, sent: [], disconnected: [],
      client: {request: {session: {user: sessionUser}, headers}},
      emit(event, data) { this.sent.push([event, data]); },
      disconnect(remote) { this.disconnected.push(remote); },
    });

    it('tells the client that access is denied instead of hanging', async function () {
      const socket = deniedSocket({username: 'bob', headerauth: true},
          {'x-authenticated-user': 'alice'});
      const result = await plugin.handleMessage('handleMessage',
          {socket, message: {type: 'CLIENT_READY'}});
      assert.equal(result, null, 'core drops the message');
      assert.deepEqual(socket.sent, [['message', {accessStatus: 'deny'}]]);
      assert.deepEqual(socket.disconnected, [true]);
    });

    it('drops the messages of a session that is not recognised as ours', async function () {
      const socket = deniedSocket({username: 'bob', is_admin: true, dn: 'uid=bob,dc=example'},
          {'x-authenticated-user': 'alice'});
      const result = await plugin.handleMessage('handleMessage',
          {socket, message: {type: 'CLIENT_READY'}});
      assert.equal(result, null, 'core drops the message');
      assert.deepEqual(socket.sent, [['message', {accessStatus: 'deny'}]]);
      assert.deepEqual(socket.disconnected, [true]);
    });

    it('keeps the messages of a session that is not recognised as ours when no header arrives',
        async function () {
          const socket = deniedSocket({username: 'bob', dn: 'uid=bob,dc=example'}, {});
          assert.equal(await plugin.handleMessage('handleMessage',
              {socket, message: {type: 'CLIENT_READY'}}), undefined);
          assert.deepEqual(socket.disconnected, []);
        });

    it('drops the messages of a foreign session whose header is unusable', async function () {
      for (const value of ['', 'a'.repeat(256)]) {
        const socket = deniedSocket(foreignUser(), {'x-authenticated-user': value});
        assert.equal(await plugin.handleMessage('handleMessage',
            {socket, message: {type: 'CLIENT_READY'}}), null, JSON.stringify(value));
        assert.deepEqual(socket.disconnected, [true]);
      }
      const socket = deniedSocket(foreignUser(), {'x-authenticated-user': 'bob, alice'});
      socket.client.request.headersDistinct = {'x-authenticated-user': ['bob', 'alice']};
      assert.equal(await plugin.handleMessage('handleMessage',
          {socket, message: {type: 'CLIENT_READY'}}), null);
    });

    it('handles a message type it cannot print', async function () {
      const socket = deniedSocket({username: 'bob', headerauth: true}, {});
      const result = await plugin.handleMessage('handleMessage',
          {socket, message: {type: {toString: null, valueOf: null}}});
      assert.equal(result, null);
      assert.deepEqual(socket.disconnected, [true]);
    });
  });

  describe('configured header names', function () {
    it('lowercases a header name configured with upper case letters', async function () {
      await loadSettings({trustProxy: true, users: {},
        ep_headerauth: {username_header: 'X-Authenticated-User',
          displayname_header: 'X-Authenticated-Name'}});
      // Node lowercases the names of incoming headers.
      const req = reqWithHeaders({'x-authenticated-user': 'alice',
        'x-authenticated-name': 'Alice A.'});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.username, 'alice');
      assert.equal(req.session.user.displayname, 'Alice A.');
    });

    it('falls back to the default when the configured name is not a string', async function () {
      await loadSettings({trustProxy: true, users: {}, ep_headerauth: {username_header: 42}});
      const req = reqWithHeaders({'x-authenticated-user': 'alice'});
      assert.deepEqual(await authenticate(req), [true]);
    });

    it('accepts a non-ASCII username delivered as Latin-1 bytes', async function () {
      // Node decodes header bytes as Latin-1, so "Weiß" sent as UTF-8 by the proxy
      // arrives as one character per byte. The username is an identity key and is
      // never re-decoded: it is used exactly as received.
      const raw = Buffer.from('Weiß', 'utf8').toString('latin1');
      const req = reqWithHeaders({'x-authenticated-user': raw});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.username, raw);
    });

    it('decodes a UTF-8 display name', async function () {
      const req = reqWithHeaders({'x-authenticated-user': 'weiss',
        'x-authenticated-name': Buffer.from('Weiß', 'utf8').toString('latin1')});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.displayname, 'Weiß');
    });

    it('leaves a display name that is not UTF-8 text alone', async function () {
      // A lone 0xe9 byte is not valid UTF-8; re-decoding would produce U+FFFD, so
      // the value is kept as received.
      const raw = `Caf${String.fromCharCode(0xe9)}`;
      const req = reqWithHeaders({'x-authenticated-user': 'cafe', 'x-authenticated-name': raw});
      assert.deepEqual(await authenticate(req), [true]);
      assert.equal(req.session.user.displayname, raw);
    });

    it('still rejects a C0 control character or DEL in either header', async function () {
      for (const bad of ['\x00', '\x1f', '\x7f']) {
        const userReq = reqWithHeaders({'x-authenticated-user': `ali${bad}ce`});
        assert.deepEqual(await authenticate(userReq), [], `username ${JSON.stringify(bad)}`);
        assert.equal(userReq.session.user, undefined);
        const nameReq = reqWithHeaders({'x-authenticated-user': 'alice',
          'x-authenticated-name': `Ali${bad}ce`});
        assert.deepEqual(await authenticate(nameReq), [true]);
        assert.equal(nameReq.session.user.displayname, undefined);
      }
    });
  });
});
