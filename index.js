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

const crypto = require('node:crypto');

const authorManager = require('ep_etherpad-lite/node/db/AuthorManager');
const {createLogger} = require('ep_plugin_helpers/logger');

const logger = createLogger('ep_headerauth');

// Property set on the session user object created by this plugin. It marks the
// session user as belonging to this plugin so that the re-validation hooks only
// touch sessions this plugin created (users who logged in by another method are
// left alone). The property is stored in the session, so it survives restarts.
const SESSION_MARKER = 'headerauth';

// Returned by readIdentityHeader for a header that is present but cannot be used
// (empty, too long, sent more than once, not a string, ...). A distinct value
// instead of null/undefined: it must not be confused with an absent header, and
// comparing against undefined is not allowed by the lint rules.
const UNUSABLE_HEADER = Symbol('unusable header');

// Prefix of the author mapper used to tie an author to an SSO username. The rest
// of the mapper is the SHA-256 hex digest of the username, so the database key
// "mapper2author:headerauth:<64 hex chars>" is 89 characters long and fits into
// the 100 character key limit of the SQL backends (ueberdb2's mysql, mssql and
// postgres drivers reject longer keys) for any accepted username. Two different
// usernames do not share a mapper: SHA-256 collisions cannot be produced, and
// the digest is computed over the exact bytes of the username, so usernames stay
// case-sensitive.
const AUTHOR_MAPPER_PREFIX = 'headerauth:';

// Usernames that must never be used, even though some of them are harmless as
// object keys: they name interesting prototype properties.
const UNSAFE_USERNAMES = new Set(['__proto__', 'constructor', 'prototype']);

// Longest accepted header value. Anything longer is treated as invalid.
const MAX_HEADER_VALUE_LENGTH = 255;

// Properties that core puts on a session user without saying anything about who
// the user is (core remembers pad authorizations there). They are ignored when
// deciding whether an unmarked session user looks like one written by an older
// version of this plugin.
const NON_IDENTITY_PROPERTIES = new Set(['padAuthorizations']);

// The only properties an older version of this plugin put on the session user it
// stored in the session for a user that is not a key of settings.users: it stored
// that user's empty entry and set `username`, plus `displayname` when the display
// name header was present. Anything else on such a session user -- `is_admin`,
// `readOnly`, `canCreate`, ... -- was written by another authentication plugin.
const LEGACY_IDENTITY_PROPERTIES = new Set(['username', 'displayname']);

// Properties of a settings.users entry that this plugin copies into the session
// user it builds. Etherpad core reads is_admin (webaccess.ts, adminsettings.ts),
// readOnly (webaccess.ts, SecurityManager.ts) and canCreate (SecurityManager.ts);
// username and displayname are set by this plugin itself. Everything else in the
// entry -- password, hash, and anything a deployment put there for its own
// purposes -- is ignored, so no secret can reach the session store or the logs.
const COPYABLE_USER_PROPERTIES = ['is_admin', 'readOnly', 'canCreate'];

// The socket.io namespaces Etherpad creates. The handshake of a namespace does
// not pass through webaccess.ts, so each of them gets its own identity check.
// Guarded everywhere: older cores may not have all of them.
const SOCKET_NAMESPACES = ['/', '/settings', '/pluginfw/installer'];

let settings;

// sessionID -> the sockets of that session, across all namespaces. Used to close
// the sockets of a session whose HTTP identity changed.
const socketsBySession = new Map();

// Returns this plugin's settings. Never nullish.
const pluginSettings = () => ((settings != null && settings.ep_headerauth) || {});

// The re-validation hooks only run when ep_headerauth.revalidate is not false.
const revalidateEnabled = () => pluginSettings().revalidate !== false;

// The author is tied to the username unless ep_headerauth.author_from_username
// is false.
const authorFromUsernameEnabled = () => pluginSettings().author_from_username !== false;

// True if obj has the given own property (any value, including undefined).
const hasOwn = (obj, name) => (obj != null && Object.prototype.hasOwnProperty.call(obj, name));

// True if a settings.users entry carries a secret another authentication plugin
// could check: `password` (used by Etherpad's built-in authentication;
// webaccess.ts refuses a login whose password is missing, not a string or empty)
// or `hash` (the format of plugins such as ep_hash_auth). A user configured that
// way may well have logged in with a password, so its session must not be treated
// as one of this plugin's own.
const hasConfiguredSecret = (entry) => (
  hasOwn(entry, 'password') || hasOwn(entry, 'hash'));

// True when an unmarked session user cannot have been created by core's built-in
// password authentication (webaccess.ts): that path stores a shallow copy of the
// settings.users entry with `password` deleted, so
//
//   * a session user that still carries a `password` property was not created by
//     it, and
//   * neither can one have been created for a username whose settings.users entry
//     carries no secret at all, because such a login would be refused. An entry
//     with a `hash` but no `password` counts as possibly password authenticated,
//     so those sessions are only recognised through the marker or a leftover
//     `password` property.

// This is the positive evidence used to recognise sessions written by versions of
// this plugin that did not mark them (see README.md, "Upgrading").
const notFromCorePasswordLogin = (user) => {
  if (hasOwn(user, 'password')) return true;
  const users = settings != null ? settings.users : null;
  if (users == null || typeof users !== 'object') return false;
  if (!hasOwn(users, user.username)) return false;
  return !hasConfiguredSecret(users[user.username]);
};

// True if the shape of an unmarked session user matches the object an older
// version of this plugin stored for a user that is not a key of settings.users:
// `username`, optionally `displayname`, plus whatever Etherpad adds while
// browsing pads, and nothing else. A session user carrying `is_admin`, `readOnly`
// or `canCreate` for such a username belongs to another authentication plugin.
// This is a heuristic, not proof -- see README.md, "Upgrading from 1.1.x and
// earlier", for what it cannot rule out.
const looksLikeLegacySessionUser = (user) => {
  const users = settings != null ? settings.users : null;
  if (users != null && typeof users === 'object' && hasOwn(users, user.username)) return false;
  const identityKeys = Object.keys(user)
      .filter((key) => !NON_IDENTITY_PROPERTIES.has(key));
  return identityKeys.includes('username') &&
      identityKeys.every((key) => LEGACY_IDENTITY_PROPERTIES.has(key));
};

// True if the given session user belongs to this plugin: either because this
// version marked it, or because an older version wrote it. An unmarked session
// user of an older version is recognised by positive evidence (it could not have
// been created by core's password authentication) or by its shape. Sessions that
// match neither are left alone.
const isPluginSessionUser = (user) => {
  if (user == null || typeof user !== 'object') return false;
  if (user[SESSION_MARKER] === true) return true;
  if (typeof user.username !== 'string' || user.username === '') return false;
  return notFromCorePasswordLogin(user) || looksLikeLegacySessionUser(user);
};

// True when the given session user no longer matches the identity headers of a
// request or a socket handshake. All three re-validation points use this one rule
// so that they cannot drift apart:
//
//   * a header naming the same user keeps the session;
//   * a header that is present but unusable (empty, too long, sent more than
//     once, ...) names nobody, so it is treated like a header for somebody else:
//     the session is stale whatever created it;
//   * a session recognised as this plugin's own is stale when the header is
//     absent;
//   * any other session -- created by another authentication method -- is kept
//     when the header is absent. Removing it then would make that plugin log its
//     user in again on every request.
const staleSessionUser = (user, header) => {
  if (header === UNUSABLE_HEADER) return true;
  if (typeof header !== 'string') return isPluginSessionUser(user);
  return header !== user.username;
};

// Text describing why a header does not name the session user, for log messages.
const mismatchReason = (header) => {
  if (header === UNUSABLE_HEADER) return 'the username header is present but unusable';
  if (typeof header !== 'string') return 'the username header is missing';
  return `the username header names ${describeValue(header)}`;
};

// Normalizes a header value. Returns null when the value is missing or arrived as
// an array (duplicate headers), is not a string, is empty, contains a C0 control
// character or DEL (which cannot appear in a header value anyway and would end up
// in logs), or is longer than MAX_HEADER_VALUE_LENGTH. Bytes 0x80-0xff are kept:
// Node decodes header bytes as Latin-1, so every non-ASCII name arrives there.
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

// Reads and validates one identity header of a request. Distinguishes "absent"
// from "present but unusable", because the two mean different things to the
// re-validation hooks: returns undefined when the header is not there at all,
// UNUSABLE_HEADER when it is there but cannot be used (sent more than once, not
// a string, empty, containing a control character, longer than
// MAX_HEADER_VALUE_LENGTH), and the value itself otherwise. Callers test the
// result with typeof x === 'string' (a usable value), x === UNUSABLE_HEADER
// (present but unusable) and treat everything else as absent.
const readIdentityHeader = (req, name) => {
  if (req == null || req.headers == null) return undefined;
  if (!hasOwn(req.headers, name)) return undefined;
  const raw = req.headers[name];
  if (isDuplicateHeader(req, name)) return UNUSABLE_HEADER;
  const value = normalizeHeaderValue(raw);
  return value == null ? UNUSABLE_HEADER : value;
};

// Node decodes incoming header bytes as Latin-1, so a display name that the proxy
// encoded as UTF-8 arrives as one character per byte ("Wei\u00df" instead of
// "Weiß"). Re-decoding those bytes as UTF-8 recovers the intended text; when that
// yields nothing different and well-formed, the value is kept as received. Only
// the DISPLAY NAME is decoded this way: the username is an identity key, and
// changing its bytes would change who existing users are.
const decodeDisplayName = (value) => {
  // Anything that is not a usable string -- including UNUSABLE_HEADER -- yields
  // no display name, so callers can test the result with != null.
  if (typeof value !== 'string') return null;
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 0xff) return value;
  }
  const decoded = Buffer.from(value, 'latin1').toString('utf8');
  if (decoded.includes('\uFFFD')) return value;
  return decoded;
};

// Reads the display name header and repairs the Latin-1/UTF-8 mismatch described
// above.
const readDisplaynameHeader = (req, name) => decodeDisplayName(readIdentityHeader(req, name));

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

// Decides whether a username read from the header may be used to log in. This is
// the single place that decides it: authenticate uses it for a fresh login and
// preAuthorize uses it before it rebuilds a session written by an older version
// of this plugin, so a stored session cannot survive a value that a fresh login
// with the same header would be refused. Returns a reason when the value may not
// be used, and null when it may.
const unusableLoginReason = (username) => {
  if (!settings.trustProxy) return 'the trustProxy setting is not enabled';
  // Both an absent and an unusable header fail authentication.
  if (typeof username !== 'string') return 'the username header is missing or invalid';
  if (!isSafeUsername(username)) return 'the username header has an unusable value';
  return null;
};

// Longest described value in a log message.
const MAX_DESCRIBED_LENGTH = 64;

// Characters that must never reach a log message raw. JSON.stringify escapes the
// C0 controls itself but leaves everything above U+007f as it is, so the rest is
// escaped separately: the C1 controls (U+0080-U+009F, which survive the UTF-8
// re-decode of a display name), U+2028/U+2029 (a log viewer may treat them as a
// line break) and the bidirectional controls (U+200E, U+200F, U+202A-U+202E,
// U+2066-U+2069), which can hide part of what follows them from whoever reads the
// log.
// eslint-disable-next-line no-control-regex
const CONTROL_LOG_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/gu;
const TEXT_LOG_CHARACTERS = /[\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu;

// One unsafe character as its escape sequence.
const escapeLogCharacter = (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`;

// Renders a client-controlled value for a log message: JSON-encoded (so quotes
// and the C0 controls cannot break out of the value), every remaining unsafe
// character escaped, and capped. Every header-derived or client-derived value
// that is logged goes through this.
const describeValue = (value) => {
  let text;
  try {
    text = JSON.stringify(value);
  } catch (err) {
    text = null;
  }
  if (typeof text !== 'string') text = '[unprintable]';
  text = text.replace(CONTROL_LOG_CHARACTERS, escapeLogCharacter);
  text = text.replace(TEXT_LOG_CHARACTERS, escapeLogCharacter);
  if (text.length > MAX_DESCRIBED_LENGTH) {
    text = `${text.slice(0, MAX_DESCRIBED_LENGTH)}...`;
  }
  return text;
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

// Builds a NEW session user object for the given username. Only the documented
// core properties of a matching settings.users entry are copied (is_admin,
// readOnly, canCreate); secrets and everything else are dropped, and the shared
// settings object is never modified.
const buildSessionUser = (username, displayname) => {
  const users = settings != null ? settings.users : null;
  const configured = (users != null && typeof users === 'object' &&
      hasOwn(users, username)) ? users[username] : null;
  const user = {};
  if (configured != null && typeof configured === 'object') {
    for (const key of COPYABLE_USER_PROPERTIES) {
      if (hasOwn(configured, key)) user[key] = cloneValue(configured[key]);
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

// The author token of a request/socket, if any. This does not check anything
// about the origin: core strips the cookie header and replaces the express
// session of a socket whose pad origin is not allowed before this plugin sees it
// (stripAmbientCredentials in src/node/hooks/express/socketio.ts), so such a
// socket simply has no token here.
const getRequestToken = (req) => {
  if (req == null) return null;
  const prefix = (settings != null && settings.cookie != null && settings.cookie.prefix) || '';
  return readCookie(req.headers != null ? req.headers.cookie : null, `${prefix}token`);
};

// The id of the express session behind a request or a socket handshake request.
const getSessionID = (req) => {
  if (req == null) return null;
  if (typeof req.sessionID === 'string' && req.sessionID !== '') return req.sessionID;
  if (req.session != null && typeof req.session.id === 'string' && req.session.id !== '') {
    return req.session.id;
  }
  return null;
};

// Closes one socket. A pad socket is told that access is denied first, with the
// same message core sends when it refuses a user (PadMessageHandler.ts emits
// {accessStatus: 'deny'} on the 'message' event), so the pad shows its normal
// "no access" state instead of hanging.
const closeSocket = (socket) => {
  try {
    if (socket == null) return;
    const namespace = socket.nsp != null ? socket.nsp.name : null;
    if (namespace == null || namespace === '/') socket.emit('message', {accessStatus: 'deny'});
    socket.disconnect(true);
  } catch (err) {
    logger.warn(`Failed to close a socket.io connection: ${err.message}`);
  }
};

// Closes every socket that belongs to the given session. Called when an HTTP
// request shows that the identity of the session changed: the sockets that are
// still open were opened by the previous identity and keep working otherwise.
const closeSocketsOfSession = (sessionID) => {
  if (sessionID == null) return;
  const sockets = socketsBySession.get(sessionID);
  socketsBySession.delete(sessionID);
  if (sockets == null || sockets.size === 0) return;
  logger.info(`Closing ${sockets.size} socket.io connection(s) of a session whose identity ` +
              'changed');
  for (const socket of [...sockets]) closeSocket(socket);
};

// Remembers the sockets of a session so that they can be closed later. Registered
// as a 'connection' listener, so only connections that passed the middleware (and
// therefore have a session) are tracked.
const trackSocket = (socket) => {
  try {
    const sessionID = getSessionID(socket.request);
    if (sessionID == null || typeof socket.once !== 'function') return;
    let sockets = socketsBySession.get(sessionID);
    if (sockets == null) {
      sockets = new Set();
      socketsBySession.set(sessionID, sockets);
    }
    sockets.add(socket);
    socket.once('disconnect', () => {
      sockets.delete(socket);
      // Only drop the map entry when it still holds this very Set. A socket that
      // disconnects late must not delete the Set a newer socket of the same
      // session already registered under it (closeSocketsOfSession removes the
      // entry, and the session id does not change).
      if (sockets.size === 0 && socketsBySession.get(sessionID) === sockets) {
        socketsBySession.delete(sessionID);
      }
    });
  } catch (err) {
    logger.warn(`Failed to track a socket.io connection: ${err.message}`);
  }
};

// True when the session user of this socket no longer matches the identity
// headers of its handshake request. One rule for both checks below.
const socketIdentityIsStale = (socket) => {
  const req = socket != null ? socket.request : null;
  const user = req != null && req.session != null ? req.session.user : null;
  if (user == null || typeof user !== 'object') return false;
  return staleSessionUser(user, readIdentityHeader(req, pluginSettings().username_header));
};

// socket.io middleware for one namespace: rejects a handshake whose session user
// no longer matches the identity headers, using exactly the rule preAuthorize
// applies to HTTP requests (see staleSessionUser). The handshake does not go
// through webaccess.ts, so without this check a stale session cookie would be
// accepted by the admin namespaces too. Core registers its session middleware
// before calling the socketio hook, and middlewares run in registration order, so
// socket.request.session is normally loaded here -- but see
// identityOnConnection below for the namespaces where it is not.
const identityMiddleware = (socket, next) => {
  try {
    if (!revalidateEnabled()) return next();
    if (!socketIdentityIsStale(socket)) return next();
    const header = readIdentityHeader(socket.request, pluginSettings().username_header);
    logger.warn(`Rejected socket.io connection to ${describeValue(socket.nsp?.name)}: ` +
                `${mismatchReason(header)}`);
    // Fail closed: a connection whose identity cannot be checked is not accepted.
    return next(new Error('identity mismatch'));
  } catch (err) {
    logger.warn(`Rejecting a socket.io connection: ${err.message}`);
    return next(new Error('identity check failed'));
  }
};

exports.authenticate = (hookName, {req}, cb) => {
  logger.debug('authenticate');
  const hs = pluginSettings();
  const username = readIdentityHeader(req, hs.username_header);
  const reason = unusableLoginReason(username);
  if (reason != null) {
    logger.warn(`authenticate: Failed authentication from IP ${req.ip}: ${reason}`);
    // Header values are not logged: they include cookies and credentials. Only
    // the names are, and each of them is client-controlled too.
    const names = Object.keys(req.headers != null ? req.headers : {})
        .map(describeValue).join(', ').slice(0, 500);
    logger.debug(`authenticate: Headers received: ${names}`);
    return cb([]);
  }
  const displayname = readDisplaynameHeader(req, hs.displayname_header);
  // Always build a new object: the session user must not be the shared
  // settings.users entry, and the settings must not gain entries.
  req.session.user = buildSessionUser(username, displayname);
  logger.info(`authenticate: Successful authentication from IP ${req.ip} ` +
              `for user ${describeValue(username)}`);
  if (displayname != null) {
    logger.info(`authenticate: User ${describeValue(username)} has display name ` +
                `${describeValue(displayname)}`);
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
  const session = req.session;
  const user = session != null ? session.user : null;
  if (user == null || typeof user !== 'object') return [];
  const hs = pluginSettings();
  const header = readIdentityHeader(req, hs.username_header);
  const displayname = readDisplaynameHeader(req, hs.displayname_header);
  if (!staleSessionUser(user, header)) {
    if (user[SESSION_MARKER] === true) {
      // Pick up a changed display name right away instead of waiting for the
      // session to end. A missing or invalid display name header leaves the
      // stored one alone.
      if (displayname != null && displayname !== user.displayname) {
        logger.debug(`preAuthorize: Updating the display name of ${describeValue(user.username)} ` +
                    `(${describeValue(user.displayname)}) to ${describeValue(displayname)}`);
        user.displayname = displayname;
      }
    } else if (isPluginSessionUser(user)) {
      // A session written by a version of this plugin that did not mark its
      // users, whose header still names the same user. It is only kept when the
      // very same value would log in today: an unsafe username, or a deployment
      // that no longer trusts the proxy, is refused for a fresh login, so such a
      // stored session is removed like any other stale one instead of being
      // rebuilt.
      const reason = unusableLoginReason(header);
      if (reason != null) {
        logger.warn('preAuthorize: Removing the unmarked session user ' +
                    `${describeValue(user.username)}: ${reason}`);
        delete req.session.user;
        closeSocketsOfSession(getSessionID(req));
        return [];
      }
      // Rebuild it: it gains the marker (so it is recognised without inference
      // from now on), drops whatever was copied out of the settings.users entry
      // -- a password or hash included -- and picks up the properties configured
      // now. The user is not asked to log in again, and the identity does not
      // change, so open sockets are left alone.
      logger.info('preAuthorize: Rebuilding the unmarked session user ' +
                  `${describeValue(user.username)} from the current configuration`);
      const rebuilt = buildSessionUser(user.username,
          displayname != null ? displayname : user.displayname);
      // Core remembers the pads this user was granted access to on the session
      // user; keeping them avoids denying an action between two page loads.
      if (user.padAuthorizations != null) {
        rebuilt.padAuthorizations = cloneValue(user.padAuthorizations);
      }
      session.user = rebuilt;
    }
    return [];
  }
  logger.info(`preAuthorize: Removing session user ${describeValue(user.username)}: ` +
              `${mismatchReason(header)}`);
  const sessionID = getSessionID(req);
  // Remove the whole user object so that none of the old user's per-session data
  // (displayname, padAuthorizations, ...) survives.
  delete req.session.user;
  // Sockets that are already open belong to the old identity.
  closeSocketsOfSession(sessionID);
  return [];
};

// The namespaces that already got the check, so that no namespace is ever given
// the middleware twice: the enumeration below and the 'new_namespace' event can
// report the same namespace, and the hook may run more than once.
const checkedNamespaces = new WeakSet();

// Runs after every middleware of the namespace: socket.io calls the 'connection'
// listeners once the handshake middlewares have all run. It stays as a fallback
// for the namespaces where the middleware cannot run last -- see
// keepIdentityMiddlewareLast -- and for the paths that skip the middlewares
// altogether (socket.io's connectionStateRecovery with skipMiddlewares).
// This listener sees the loaded session, closes the socket of a stale identity
// and tracks the ones that are fine.
const identityOnConnection = (socket) => {
  try {
    if (!revalidateEnabled()) return trackSocket(socket);
    if (!socketIdentityIsStale(socket)) return trackSocket(socket);
    const header = readIdentityHeader(socket.request, pluginSettings().username_header);
    logger.warn(`Closing a socket.io connection to ${describeValue(socket.nsp?.name)}: ` +
                `${mismatchReason(header)}`);
    return closeSocket(socket);
  } catch (err) {
    logger.warn(`Closing a socket.io connection: ${err.message}`);
    return closeSocket(socket);
  }
};

// Keeps the identity middleware last in a namespace's middleware list.
// socket.io's Namespace#use() pushes onto its private `_fns` array and run()
// walks that array in order, so a middleware another plugin registers after our
// hook ran would otherwise come after ours -- and on a namespace announced
// through 'new_namespace' that is exactly what happens: socket.io emits the
// event synchronously inside Server#of(), before the creating plugin can chain
// its own .use() calls, so at our turn socket.request.session is not loaded yet
// and the check passes. Wrapping use() moves our middleware back to the end of
// _fns whenever somebody appends one, which keeps the session middleware of
// other plugins ahead of the check. The relative order of everybody else's
// middlewares is untouched, and ours is never added twice.
// Namespaces whose _fns is not an array (a stand-in without one, or a socket.io
// version that stores them differently) keep the plain behaviour: nothing is
// reordered and no error is thrown. Only namespaces announced through
// 'new_namespace' get this wrapper: on the namespaces that exist when the hook
// runs core's session middleware already precedes ours, and a middleware another
// plugin adds there later must stay after the check.
const keepIdentityMiddlewareLast = (namespace) => {
  const originalUse = namespace.use;
  if (typeof originalUse !== 'function') return;
  // An arrow function: it does not need `this`, and the original is called with
  // the namespace explicitly below.
  namespace.use = (...args) => {
    const result = originalUse.apply(namespace, args);
    try {
      // Read the array again on every call: it may have been replaced.
      const fns = namespace._fns;
      if (!Array.isArray(fns)) return result;
      const index = fns.indexOf(identityMiddleware);
      if (index !== -1 && index !== fns.length - 1) {
        fns.splice(index, 1);
        fns.push(identityMiddleware);
      }
    } catch (err) {
      logger.warn(`Could not keep the identity middleware last: ${err.message}`);
    }
    return result;
  };
};

// Adds the identity check and the socket tracking to one namespace. Returns true
// when it was added. `keepLast` asks for the middleware to be moved back to the
// end of the list whenever somebody appends one (see keepIdentityMiddlewareLast).
const checkNamespace = (namespace, description, keepLast = false) => {
  try {
    if (namespace == null || typeof namespace.use !== 'function') return false;
    if (checkedNamespaces.has(namespace)) return false;
    checkedNamespaces.add(namespace);
    namespace.use(identityMiddleware);
    if (keepLast) keepIdentityMiddlewareLast(namespace);
    if (typeof namespace.on === 'function') namespace.on('connection', identityOnConnection);
    return true;
  } catch (err) {
    // One broken namespace must never stop the startup.
    logger.warn(`socketio: could not check the ${description} namespace: ${err.message}`);
    return false;
  }
};

// The namespaces that exist right now. socket.io keeps them privately (a Map in
// v4, a plain object in older versions); anything unexpected is ignored, the
// explicit list below still covers Etherpad's own namespaces.
const existingNamespaces = (io) => {
  const found = [];
  const nsps = io._nsps != null ? io._nsps : io.nsps;
  if (nsps instanceof Map) {
    for (const [name, namespace] of nsps) found.push([name, namespace]);
  } else if (nsps != null && typeof nsps === 'object') {
    for (const name of Object.keys(nsps)) found.push([name, nsps[name]]);
  }
  return found;
};

// Registers the socket.io identity check. The socketio hook runs after core has
// created its namespaces and registered its own middleware, so appending a
// middleware to each namespace usually runs it after the session has been loaded;
// the 'connection' listener added to every namespace covers the namespaces where
// it does not (see identityOnConnection). Note that socket.io's Server#use() only
// adds to the default namespace, so every namespace has to be handled separately.
// Namespaces other plugins create -- now or later -- are covered too: the ones
// that exist are enumerated here, and the rest arrive through socket.io's
// 'new_namespace' event.
exports.socketio = (hookName, {io: _io}) => {
  if (_io == null || typeof _io.of !== 'function') {
    logger.warn('socketio: no socket.io server in the hook context; ' +
                'socket.io handshakes are not checked');
    return;
  }
  if (!revalidateEnabled()) {
    logger.debug('socketio: revalidation is disabled');
    return;
  }
  for (const [name, namespace] of existingNamespaces(_io)) {
    checkNamespace(namespace, describeValue(name));
  }
  for (const name of SOCKET_NAMESPACES) {
    // socket.io's of() creates the namespace when it does not exist yet, so this
    // also covers cores that do not have all of these.
    checkNamespace(_io.of(name), describeValue(name));
  }
  try {
    if (typeof _io.on === 'function') {
      _io.on('new_namespace', (namespace) => {
        const name = namespace != null ? namespace.name : null;
        // A namespace created after the hook ran: its middlewares are still being
        // registered, so the check has to stay last.
        checkNamespace(namespace, describeValue(name), true);
      });
    }
  } catch (err) {
    logger.warn(`socketio: could not watch for new namespaces: ${err.message}`);
  }
};

exports.handleMessage = async (hookName, {socket, message, sessionInfo}) => {
  logger.debug('handleMessage');
  const req = socket.client.request;
  const session = req.session;
  const user = session != null ? session.user : null;
  if (user == null || typeof user !== 'object') {
    logger.debug('handleMessage: User info missing from session');
    return;
  }
  // The socket handshake carries the headers of the page load that opened it. If
  // they no longer match the session user, the socket belongs to somebody else:
  // drop the message (core drops a message when a handleMessage hook returns
  // null), tell the client that access is denied -- otherwise the pad just keeps
  // loading -- and close the socket. Reloading the page goes through
  // preAuthorize/authenticate again.
  if (revalidateEnabled()) {
    const header = readIdentityHeader(req, pluginSettings().username_header);
    if (staleSessionUser(user, header)) {
      logger.warn(`handleMessage: Dropping a ${describeValue(message.type)} message: ` +
                  `${mismatchReason(header)}, which does not match the session user`);
      closeSocket(socket);
      return null;
    }
  }
  const {displayname} = user;
  if (displayname == null) return;
  if (message.type === 'COLLABROOM' && message.data != null &&
      message.data.type === 'USERINFO_UPDATE') {
    const {data: {userInfo} = {}} = message;
    if (userInfo == null || typeof userInfo !== 'object') return;
    if (userInfo.name !== displayname) {
      logger.debug('handleMessage: Overriding the name chosen by the user ' +
                   `(${describeValue(userInfo.name)}) with ${describeValue(displayname)}`);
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
    // Same order as core: the HttpOnly cookie first, the (deprecated) token in
    // the message second.
    const token = getRequestToken(req) || normalizeHeaderValue(message.token);
    if (token == null) {
      logger.debug('handleMessage: No author ID and no token; leaving the author name alone');
      return;
    }
    // The token identifies an author and must not be logged.
    logger.debug('handleMessage: Resolving the author ID from the request');
    authorId = await authorManager.getAuthorId(token, user);
  }
  if (authorId == null) return;
  logger.debug(`handleMessage: Setting name for ${describeValue(authorId)} to ` +
              `${describeValue(displayname)}`);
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
  const mapper = `${AUTHOR_MAPPER_PREFIX}${
    crypto.createHash('sha256').update(username, 'utf8').digest('hex')}`;
  logger.debug('getAuthorId: Mapping the username to an author');
  const author = await authorManager.createAuthorIfNotExistsFor(mapper);
  if (author == null || author.authorID == null) return;
  return author.authorID;
};

exports.loadSettings = (hookName, {settings: _settings}, cb) => {
  if (_settings == null || typeof _settings !== 'object') {
    logger.warn('loadSettings: no settings object; using the defaults');
    settings = {};
  } else {
    settings = _settings;
  }
  if (settings.ep_headerauth != null && typeof settings.ep_headerauth !== 'object') {
    logger.warn('The ep_headerauth setting must be an object; using the defaults');
    settings.ep_headerauth = {};
  }
  settings.ep_headerauth = settings.ep_headerauth || settings.headerauth || {};
  if (settings.headerauth != null) {
    logger.warn('The headerauth setting is deprecated; use ep_headerauth instead');
    logger.warn('Edit your settings.json and rename headerauth to ep_headerauth');
    delete settings.headerauth;
  }
  const hs = settings.ep_headerauth;
  // Node lowercases the names of incoming headers, so a configured header name
  // with upper case letters would never match. Normalize once, here.
  for (const [name, defaultValue] of [['username_header', 'x-authenticated-user'],
    ['displayname_header', 'x-authenticated-name']]) {
    const value = hs[name] == null ? defaultValue : hs[name];
    if (typeof value !== 'string' || value === '') {
      logger.warn(`The ep_headerauth.${name} setting must be a non-empty string; ` +
                  `using ${defaultValue}`);
      hs[name] = defaultValue;
    } else {
      hs[name] = value.toLowerCase();
    }
  }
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
