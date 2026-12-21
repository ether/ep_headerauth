'use strict';

// Integration check of the re-validation over real HTTP requests against a
// running Etherpad. The unit specs in this directory call the hooks with fake
// request/socket objects; this file drives them through Etherpad's own access
// check. It skips itself when the plugin is not installed into the server under
// test (for example when the specs are run from a checkout that is not the
// installed copy).

const assert = require('assert').strict;
const common = require('ep_etherpad-lite/tests/backend/common');
const pluginDefs = require('ep_etherpad-lite/static/js/pluginfw/plugin_defs');
const settingsModule = require('ep_etherpad-lite/node/utils/Settings');
const settings = settingsModule.default != null ? settingsModule.default : settingsModule;

// Returns the hook function Etherpad calls for this plugin, or null when the
// plugin is not loaded. Core loads plugins from its plugin packages, so the copy
// this file could require directly is not necessarily the instance the server
// runs; the loaded hook functions are the ones that matter.
const loadedHook = (hookName) => {
  const hooks = pluginDefs.hooks[hookName] || [];
  const hook = hooks.find((h) => h.part != null && h.part.plugin === 'ep_headerauth');
  return hook != null ? hook.hook_fn : null;
};

describe(__filename, function () {
  this.timeout(60000);

  let agent = null;
  let ready = false;
  // The ep_headerauth settings this file configures, restored after each test
  // that changes them.
  let configured = null;

  // A pad page and an admin-only page. Etherpad answers an authorized admin
  // request to a /admin-auth path with 200 "Authorized" and any other request
  // with 401/403, which makes the identity of the session observable.
  const padUrl = '/p/headerauth-integration';
  const adminUrl = '/admin-auth/headerauth-check';

  // Every setting this file touches, remembered as it was before. A key that was
  // not there at all is removed again instead of being set to undefined.
  const MISSING = Symbol('missing');
  const backup = new Map();
  const SETTINGS_KEYS = ['requireAuthentication',
    'trustProxy',
    'users',
    'ep_headerauth',
    'headerauth'];

  const save = (key) => {
    if (backup.has(key)) return;
    const present = Object.prototype.hasOwnProperty.call(settings, key);
    backup.set(key, present ? settings[key] : MISSING);
  };

  const restore = (key) => {
    const value = backup.get(key);
    if (value === MISSING) delete settings[key];
    else settings[key] = value;
  };

  // Re-runs the loaded plugin's loadSettings hook, so that it reads the settings
  // object above instead of the one it read when Etherpad started.
  const reloadSettings = async () => {
    await new Promise((resolve, reject) => {
      loadedHook('loadSettings')('loadSettings', {settings},
          (err) => (err ? reject(err) : resolve()));
    });
  };

  // Records every call of the loaded authenticate hook while `fn` runs and puts
  // the hook back afterwards. Whether the hook ran at all -- and for which header
  // user -- shows whether a stale session was replaced, without depending on
  // Etherpad rotating the session id: rotation is a feature of newer cores only
  // (core v2.7.3 has no session regeneration at all), so asserting on the cookie
  // would make this file fail there. The wrapper takes three parameters because
  // core treats a hook function with fewer as one that does not use a callback.
  const recordAuthenticate = async (recorded, fn) => {
    const hooks = pluginDefs.hooks.authenticate || [];
    const entry = hooks.find((h) => h.part != null && h.part.plugin === 'ep_headerauth');
    assert.ok(entry != null, 'the plugin is loaded');
    const real = entry.hook_fn;
    entry.hook_fn = function (hookName, context, cb) {
      recorded.push(context.req.headers['x-authenticated-user']);
      return real(hookName, context, cb);
    };
    try {
      return await fn();
    } finally {
      entry.hook_fn = real;
    }
  };

  // supertest's agent keeps no cookie jar, so the session cookie is captured from
  // the responses and sent back explicitly. `jar` maps a cookie name to its value
  // and is updated with every Set-Cookie the server sends, so a rotated session
  // cookie is carried forward.
  const send = async (url, headers, jar) => {
    const request = agent.get(url);
    for (const [name, value] of Object.entries(headers)) request.set(name, value);
    if (jar.size > 0) {
      const cookie = [...jar].map(([name, value]) => `${name}=${value}`).join('; ');
      request.set('Cookie', cookie);
    }
    const res = await request;
    for (const raw of [].concat(res.headers['set-cookie'] || [])) {
      const pair = raw.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
    return res;
  };

  // The name of Etherpad's session cookie (src/node/hooks/express.ts).
  const sessionCookieName = () => {
    const prefix = (settings.cookie != null && settings.cookie.prefix) || '';
    return `${prefix}express_sid`;
  };

  // Logs in through the pad page and returns the cookies of the new session.
  const loginAs = async (username) => {
    const jar = new Map();
    const res = await send(padUrl, {'x-authenticated-user': username}, jar);
    assert.equal(res.status, 200, `logging in as ${username}`);
    assert.ok(jar.has(sessionCookieName()), 'the server issued a session cookie');
    return jar;
  };

  before(async function () {
    // pluginDefs is filled while Etherpad loads its plugins, which happens in
    // init(), so whether the plugin is loaded can only be decided afterwards.
    agent = await common.init();
    ready = pluginDefs.loaded && loadedHook('preAuthorize') != null &&
        loadedHook('authenticate') != null && loadedHook('loadSettings') != null;
    if (!ready) return;
    for (const key of SETTINGS_KEYS) save(key);
    settings.requireAuthentication = true;
    settings.trustProxy = true;
    // alice is configured, bob is not: only alice ends up as an admin.
    settings.users = {alice: {is_admin: true}};
    configured = {username_header: 'x-authenticated-user',
      displayname_header: 'x-authenticated-name', revalidate: true,
      author_from_username: true};
    settings.ep_headerauth = {...configured};
    await reloadSettings();
  });

  after(async function () {
    if (!ready) return;
    for (const key of SETTINGS_KEYS) restore(key);
    await reloadSettings();
  });

  it('logs a user in from the username header', async function () {
    if (!ready) return this.skip();
    await agent.get(padUrl).set('x-authenticated-user', 'bob').expect(200);
  });

  it('does not treat an unconfigured header user as an admin', async function () {
    if (!ready) return this.skip();
    await agent.get(adminUrl).set('x-authenticated-user', 'bob').expect(403);
  });

  it('replaces the session user when the header names another user', async function () {
    if (!ready) return this.skip();
    const jar = await loginAs('bob');
    // Bob's own session cookie, now sent with a header for alice. Without the
    // check Etherpad serves such a request from bob's session and never runs the
    // authenticate hook again, so what shows the replacement is that the hook ran
    // -- for alice, not for bob.
    const recorded = [];
    await recordAuthenticate(recorded, async () => {
      const padRes = await send(padUrl, {'x-authenticated-user': 'alice'}, jar);
      assert.equal(padRes.status, 200);
    });
    assert.ok(recorded.length > 0, 'Etherpad authenticated instead of using the session');
    assert.ok(recorded.every((user) => user === 'alice'),
        `authenticate ran for the header user, not for ${JSON.stringify(recorded)}`);
    // The session now belongs to alice, who is configured as an admin, so an
    // admin page answers "Authorized". Served from bob's session it would be
    // refused with 403. It also proves that whatever cookie the server sent along
    // the way -- a rotated session id or the original one -- works.
    const res = await send(adminUrl, {'x-authenticated-user': 'alice'}, jar);
    assert.equal(res.status, 200);
    assert.equal(res.text, 'Authorized');
  });

  it('refuses a request without the header once the session belonged to a header user',
      async function () {
        if (!ready) return this.skip();
        const jar = await loginAs('bob');
        // The cookie as it was issued, before anything replaced it: the SSO
        // logged out and sends no header at all.
        const original = new Map([[sessionCookieName(), jar.get(sessionCookieName())]]);
        // The observable difference is that Etherpad went through its
        // authentication flow (which fails here) instead of serving the session;
        // nothing here depends on the session id being rotated.
        const recorded = [];
        const res = await recordAuthenticate(recorded, async () => {
          const response = await send(padUrl, {}, original);
          return response;
        });
        assert.equal(res.status, 401, 'the stale session is not served');
        assert.ok(recorded.length > 0, 'the authentication flow ran');
      });

  it('serves the stale session when revalidation is disabled', async function () {
    if (!ready) return this.skip();
    // The control for the two tests above, run as both settings in one place.
    // Here bob is the admin and alice is not, which tells them apart by who the
    // admin page serves: with re-validation on, the header replaces the session
    // user, so alice -- who is not an admin -- is served and the request is
    // refused; with it off, bob's session is kept and he is served as the admin.
    //
    // A control built on a session that cannot satisfy the admin page would not
    // work: Etherpad runs the authenticate hook again for every such request
    // (webaccess.ts step 3), so the header replaces the user whatever this
    // setting says.
    settings.users = {bob: {is_admin: true}};
    settings.ep_headerauth = {...configured, revalidate: true};
    await reloadSettings();
    try {
      const onJar = await loginAs('bob');
      const onRecorded = [];
      const onRes = await recordAuthenticate(onRecorded, async () => {
        const response = await send(adminUrl, {'x-authenticated-user': 'alice'}, onJar);
        return response;
      });
      assert.equal(onRes.status, 403, 'alice replaced bob and is not an admin');
      assert.ok(onRecorded.length > 0, 'with revalidation on the hook ran for alice');
      settings.ep_headerauth = {...configured, revalidate: false};
      await reloadSettings();
      const offJar = await loginAs('bob');
      const offRecorded = [];
      const offRes = await recordAuthenticate(offRecorded, async () => {
        const response = await send(adminUrl, {'x-authenticated-user': 'alice'}, offJar);
        return response;
      });
      assert.equal(offRes.status, 200);
      assert.equal(offRes.text, 'Authorized', 'bob is served from his stale session');
      assert.deepEqual(offRecorded, [], 'with revalidation off the session is served as is');
    } finally {
      // The value this suite configures; the after() hook restores the one from
      // before the whole file ran.
      settings.users = {alice: {is_admin: true}};
      settings.ep_headerauth = {...configured};
      await reloadSettings();
    }
  });
});
