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
  const backup = {};

  // A pad page and an admin-only page. Etherpad answers an authorized admin
  // request to a /admin-auth path with 200 "Authorized" and any other request
  // with 401/403, which makes the identity of the session observable.
  const padUrl = '/p/headerauth-integration';
  const adminUrl = '/admin-auth/headerauth-check';

  before(async function () {
    ready = pluginDefs.loaded && loadedHook('preAuthorize') != null &&
        loadedHook('authenticate') != null && loadedHook('loadSettings') != null;
    if (!ready) return;
    agent = await common.init();
    backup.requireAuthentication = settings.requireAuthentication;
    backup.trustProxy = settings.trustProxy;
    backup.users = settings.users;
    backup.epHeaderauth = settings.ep_headerauth;
    settings.requireAuthentication = true;
    settings.trustProxy = true;
    // alice is configured, bob is not: only alice ends up as an admin.
    settings.users = {alice: {is_admin: true}};
    settings.ep_headerauth = {username_header: 'x-authenticated-user',
      displayname_header: 'x-authenticated-name', revalidate: true,
      author_from_username: true};
    // Re-run the loaded plugin's loadSettings hook so that it reads the settings
    // above instead of the ones Etherpad started with.
    await new Promise((resolve, reject) => {
      loadedHook('loadSettings')('loadSettings', {settings},
          (err) => (err ? reject(err) : resolve()));
    });
  });

  // Puts a setting back the way it was; a setting that did not exist is removed
  // again instead of being set to undefined.
  const restore = (name) => {
    if (backup[name] === undefined) delete settings[name];
    else settings[name] = backup[name];
  };

  after(async function () {
    if (!ready) return;
    restore('requireAuthentication');
    restore('trustProxy');
    restore('users');
    restore('ep_headerauth');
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
    // The same agent keeps the cookie from the previous requests: the session
    // still holds bob, and the header now says alice, who is configured as an
    // admin. A 200 here means the stale session was removed and alice logged in.
    const res = await agent.get(adminUrl).set('x-authenticated-user', 'alice').expect(200);
    assert.equal(res.text, 'Authorized');
  });

  it('refuses a request without the header once the session belonged to a header user',
      async function () {
        if (!ready) return this.skip();
        await agent.get(padUrl).expect(401);
      });
});
