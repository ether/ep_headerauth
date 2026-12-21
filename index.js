'use strict';

// Copyright 2020 Richard Hansen
//
// Licensed under the Apache License, Version 2.0 (the "License"); you
// may not use this file except in compliance with the License. You
// may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
const {createLogger} = require('ep_plugin_helpers/logger');

const logger = createLogger('ep_headerauth');

// Property set on the session user object created by this plugin. It marks the
// session user as belonging to this plugin so that the re-validation hooks only
// touch sessions this plugin created (users who logged in by another method are
// left alone). The property is stored in the session, so it survives restarts.
const SESSION_MARKER = 'headerauth';

// Prefix of the author mapper used to tie an author to an SSO username. The
// resulting database key looks like "mapper2author:headerauth:alice", which is
// never confused with an author token.
const AUTHOR_MAPPER_PREFIX = 'headerauth:';

// Usernames that must never be used, even though some of them are harmless as
// object keys: they name interesting prototype properties.
const UNSAFE_USERNAMES = new Set(['__proto__', 'constructor', 'prototype']);

// Longest accepted header value. Anything longer is treated as invalid.
const MAX_HEADER_VALUE_LENGTH = 255;

// Properties that core puts on a session user without saying anything about who
// the user is (core remembers pad authorizations there). They are ignored when
// deciding whether an unmarked session user was created by an older version of
// this plugin.
const NON_IDENTITY_PROPERTIES = new Set(['padAuthorizations']);

// The only properties an older version of this plugin put on the session user it
// stored in the session (the settings.users entry itself, plus `displayname`).
const LEGACY_IDENTITY_PROPERTIES = new Set(['username', 'displayname', 'is_admin']);

// Properties of a settings.users entry that must never be copied into a session
// (they would end up in the session store and in logs).
const SECRET_PROPERTIES = new Set(['password', 'hash', 'passwordhash', 'hashedpassword']);

let settings;

// Returns this plugin's settings. Never nullish.
const pluginSettings = () => ((settings != null && settings.ep_headerauth) || {});

// The re-validation hooks only run when ep_headerauth.revalidate is not false.
const revalidateEnabled = () => pluginSettings().revalidate !== false;

// The author is tied to the username unless ep_headerauth.author_from_username
// is false.
const authorFromUsernameEnabled = () => pluginSettings().author_from_username !== false;

// True if the given session user belongs to this plugin: either because this
// version marked it, or because it was created by an older version of this
// plugin, which stored the settings.users entry itself in the session and set
// only `username` and optionally `displayname` on it (see the upgrade note in
// README.md). Sessions created by core's built-in password authentication are
// left alone: core only authenticates a username that is a key of
// settings.users, so those deployments keep their sessions.
const isPluginSessionUser = (user) => {
  if (user == null || typeof user !== 'object') return false;
  if (user[SESSION_MARKER] === true) return true;
  if (typeof user.username !== 'string') return false;
  const users = settings != null ? settings.users : null;
  if (users != null && typeof users === 'object' &&
      Object.prototype.hasOwnProperty.call(users, user.username)) return false;
  return Object.keys(user)
      .filter((key) => !NON_IDENTITY_PROPERTIES.has(key))
      .every((key) => LEGACY_IDENTITY_PROPERTIES.has(key));
};

// Normalizes a header value. Returns null when the value is missing, arrived as
// an array (duplicate headers), is not a string, is empty, contains control
// characters, or is longer than MAX_HEADER_VALUE_LENGTH.
const normalizeHeaderValue = (value) => {
  if (value == null) return null;
  if (Array.isArray(value)) return null;
  if (typeof value !== 'string') return null;
  if (value.length === 0 || value.length > MAX_HEADER_VALUE_LENGTH) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(value)) return null;
  return value;
};

// True if the request carries the named header more than once. Node joins
// repeated headers into a single comma-separated string, so such a value cannot
// be trusted to name one identity ("alice" + "bob" arrives as "alice, bob").
// Requests that do not expose headersDistinct (fake objects in tests) fall back
// to the plain value check. Commas inside a single header value are fine: LDAP
// distinguished names used as usernames contain them.
const isDuplicateHeader = (req, name) => {
  if (req == null || req.headersDistinct == null) return false;
  const values = req.headersDistinct[String(name).toLowerCase()];
  return Array.isArray(values) && values.length > 1;
};

// Reads and validates one identity header of a request. Returns null when the
// header is missing, sent more than once, or has an unusable value.
const readIdentityHeader = (req, name) => {
  if (req == null || req.headers == null) return null;
  if (isDuplicateHeader(req, name)) return null;
  return normalizeHeaderValue(req.headers[name]);
};

// True if the value is safe to use as a username (and therefore as an object
// key, a database key fragment, and a log message).
const isSafeUsername = (username) => {
  if (normalizeHeaderValue(username) == null) return false;
  if (username.trim() === '') return false;
  if (UNSAFE_USERNAMES.has(username)) return false;
  // Reject the names of the other interesting Object.prototype properties
  // (toString, valueOf, hasOwnProperty, ...).
  if (Object.prototype.hasOwnProperty.call(Object.prototype, username)) return false;
  return true;
};

// Copies a value out of the settings object so that per-session writes cannot
// reach the shared configuration. Nested plain objects and arrays are copied
// too; anything else (and anything deeper than a few levels) is taken as is.
const cloneValue = (value, depth = 0) => {
  if (depth >= 4) return value;
  if (Array.isArray(value)) return value.map((item) => cloneValue(item, depth + 1));
  if (value != null && typeof value === 'object') {
    const copy = {};
    for (const key of Object.keys(value)) copy[key] = cloneValue(value[key], depth + 1);
    return copy;
  }
  return value;
};

// Builds a NEW session user object for the given username. Configured properties
// (is_admin, ...) of a matching settings.users entry are copied, secret
// properties are not, and the shared settings object is never modified.
const buildSessionUser = (username, displayname) => {
  const users = settings != null ? settings.users : null;
  const configured = (users != null && typeof users === 'object' &&
      Object.prototype.hasOwnProperty.call(users, username)) ? users[username] : null;
  const user = {};
  if (configured != null && typeof configured === 'object') {
    for (const key of Object.keys(configured)) {
      if (SECRET_PROPERTIES.has(key.toLowerCase())) continue;
      user[key] = cloneValue(configured[key]);
    }
  }
  user.username = username;
  user[SESSION_MARKER] = true;
  if (displayname != null) user.displayname = displayname;
  return user;
};

// Reads one cookie from a raw Cookie header. Same rules as the equivalent helper
// in src/node/utils/socketOrigin.ts: first match wins, undecodable values count
// as absent.
const readCookie = (cookieHeader, name) => {
  if (typeof cookieHeader !== 'string' || cookieHeader === '') return null;
  const match = cookieHeader.split(/;\s*/).find((c) => c.split('=')[0] === name);
  if (match == null) return null;
  const raw = match.split('=').slice(1).join('=');
  try {
    return decodeURIComponent(raw);
  } catch (err) {
    return null;
  }
};

// The author token of a request/socket, if any. Sockets opened by a page on
// another origin are marked by core and must not act on the visitor's cookies.
const getRequestToken = (req) => {
  if (req == null) return null;
  const prefix = (settings != null && settings.cookie != null && settings.cookie.prefix) || '';
  return readCookie(req.headers != null ? req.headers.cookie : null, `${prefix}token`);
};

exports.authenticate = (hookName, {req}, cb) => {
  logger.debug('authenticate');
  if (!settings.trustProxy) {
    logger.warn(`authenticate: Failed authentication from IP ${req.ip}: ` +
                'the trustProxy setting is not enabled');
    return cb([]);
  }
  const hs = pluginSettings();
  const username = readIdentityHeader(req, hs.username_header);
  if (username == null) {
    logger.warn(`authenticate: Failed authentication from IP ${req.ip}: ` +
                `the ${hs.username_header} header is missing or invalid`);
    for (const hdr of Object.keys(req.headers)) {
      logger.debug(`authenticate: Header: ${hdr}: ${req.headers[hdr]}`);
    }
    return cb([]);
  }
  if (!isSafeUsername(username)) {
    logger.warn(`authenticate: Failed authentication from IP ${req.ip}: ` +
                `the ${hs.username_header} header has an unusable value`);
    return cb([]);
  }
  const displayname = readIdentityHeader(req, hs.displayname_header);
  // Always build a new object: the session user must not be the shared
  // settings.users entry, and the settings must not gain entries.
  req.session.user = buildSessionUser(username, displayname);
  logger.info(`authenticate: Successful authentication from IP ${req.ip} for user ${username}`);
  if (displayname != null) {
    logger.info(`authenticate: User ${username} has display name ${displayname}`);
  }
  return cb([true]);
};

// Clears a session user that no longer matches the identity headers. This hook
// never grants or denies access: it always returns an empty list so that core
// continues with its normal flow (the authenticate hook logs the new user in, or
// authentication fails when the header is gone).
exports.preAuthorize = (hookName, {req}) => {
  logger.debug('preAuthorize');
  if (!revalidateEnabled()) return [];
  const user = req.session != null ? req.session.user : null;
  if (!isPluginSessionUser(user)) return [];
  const hs = pluginSettings();
  const username = readIdentityHeader(req, hs.username_header);
  if (username === user.username) {
    // Pick up a changed display name right away instead of waiting for the
    // session to end. A missing or invalid display name header leaves the stored
    // one alone.
    const displayname = readIdentityHeader(req, hs.displayname_header);
    if (displayname != null && displayname !== user.displayname) {
      logger.debug(`preAuthorize: Updating the display name of ${username} ` +
                  `(${user.displayname}) to ${displayname}`);
      user.displayname = displayname;
    }
    return [];
  }
  if (username == null) {
    logger.info(`preAuthorize: Removing session user ${user.username}: ` +
                'the username header is missing or invalid');
  } else {
    logger.info(`preAuthorize: Removing session user ${user.username}: ` +
                `the username header names ${username}`);
  }
  // Remove the whole user object so that none of the old user's per-session data
  // (displayname, padAuthorizations, ...) survives.
  delete req.session.user;
  return [];
};

exports.handleMessage = async (hookName, {socket, message, sessionInfo}) => {
  logger.debug('handleMessage');
  const req = socket.client.request;
  const session = req.session;
  const user = session != null ? session.user : null;
  if (user == null) {
    logger.debug('handleMessage: User info missing from session');
    return;
  }
  // The socket handshake carries the headers of the page load that opened it. If
  // they no longer match the session user, the socket belongs to somebody else:
  // drop the message (core drops a message when a handleMessage hook returns
  // null). Reloading the page goes through preAuthorize/authenticate again.
  if (revalidateEnabled() && isPluginSessionUser(user)) {
    const username = readIdentityHeader(req, pluginSettings().username_header);
    if (username !== user.username) {
      logger.warn(`handleMessage: Dropping ${message.type} message from socket ${socket.id}: ` +
                  'the identity headers do not match the session user');
      return null;
    }
  }
  const {displayname} = user;
  if (displayname == null) return;
  if (message.type === 'COLLABROOM' && message.data != null &&
      message.data.type === 'USERINFO_UPDATE') {
    const {data: {userInfo} = {}} = message;
    if (userInfo != null && userInfo.name !== displayname) {
      logger.debug('handleMessage: Overriding the name chosen by the user ' +
                   `(${userInfo.name}) with ${displayname}`);
      userInfo.name = displayname;
    }
    return;
  }
  if (message.type !== 'CLIENT_READY') {
    return;
  }
  // Core resolves the author before it calls this hook and puts the result in the
  // hook context, so prefer that: it is the author core will actually use, and it
  // works when the browser sends no token (the author token is an HttpOnly cookie
  // since Etherpad 2.7.3). Fall back to resolving a token ourselves.
  let authorId = sessionInfo != null ? sessionInfo.authorId : null;
  if (authorId == null) {
    const token = normalizeHeaderValue(message.token) ||
        (socket.data != null && socket.data.ambientCredentials === false ?
            null : getRequestToken(req));
    if (token == null) {
      logger.debug('handleMessage: No author ID and no token; leaving the author name alone');
      return;
    }
    logger.debug(`handleMessage: getting author ID for token ${token}`);
    authorId = await authorManager.getAuthorId(token, user);
  }
  if (authorId == null) return;
  logger.debug(`handleMessage: Setting name for ${authorId} to ${displayname}`);
  await authorManager.setAuthorName(authorId, displayname);
};

// Ties the author to the SSO username so that the same user is the same author on
// every browser and two users sharing a browser are two authors. Only sessions
// created by this version are considered: a session that predates the upgrade
// keeps its existing author until its identity changes (which forces a new
// login), so earlier edits stay attributed as they were.
exports.getAuthorId = async (hookName, context) => {
  if (!authorFromUsernameEnabled()) return;
  const user = context.user;
  if (user == null || user[SESSION_MARKER] !== true) return;
  const {username} = user;
  if (!isSafeUsername(username)) return;
  const mapper = `${AUTHOR_MAPPER_PREFIX}${username}`;
  logger.debug(`getAuthorId: Mapping ${mapper} to an author`);
  const author = await authorManager.createAuthorIfNotExistsFor(mapper);
  if (author == null || author.authorID == null) return;
  return author.authorID;
};

exports.loadSettings = (hookName, {settings: _settings}, cb) => {
  settings = _settings;
  settings.ep_headerauth = settings.ep_headerauth || settings.headerauth || {};
  if (settings.headerauth != null) {
    logger.warn('The headerauth setting is deprecated; use ep_headerauth instead');
    logger.warn('Edit your settings.json and rename headerauth to ep_headerauth');
    delete settings.headerauth;
  }
  const hs = settings.ep_headerauth;
  if (hs.username_header == null) hs.username_header = 'x-authenticated-user';
  if (hs.displayname_header == null) hs.displayname_header = 'x-authenticated-name';
  for (const [name, defaultValue] of [['revalidate', true], ['author_from_username', true]]) {
    if (hs[name] == null) {
      hs[name] = defaultValue;
    } else if (typeof hs[name] !== 'boolean') {
      logger.warn(`The ep_headerauth.${name} setting must be a boolean; using ${defaultValue}`);
      hs[name] = defaultValue;
    }
  }
  return cb();
};
