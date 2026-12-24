![Publish Status](https://github.com/ether/ep_headerauth/workflows/Node.js%20Package/badge.svg) [![Backend Tests Status](https://github.com/ether/ep_headerauth/actions/workflows/test-and-release.yml/badge.svg)](https://github.com/ether/ep_headerauth/actions/workflows/test-and-release.yml)

# HTTP Header Authentication for Etherpad

Etherpad plugin to use a reverse proxy's HTTP headers for authentication.

If the `X-Authenticated-User` header is present in the HTTP request coming from
your reverse proxy, then the user is considered to have already been
authenticated by your reverse proxy. The header's value is used as the user's
username.

If the `X-Authenticated-Name` header is present, the user's displayed name is
forced to that header's value.

The headers used by the plugin can be customized.

## Configuration

To use this plugin the `trustProxy` and `requireAuthentication` config items
must be set to true, otherwise it won't work as expected.

In your `settings.json`:

```
{
  // ...
  "trustProxy": true,
  "requireAuthentication": true,
  "ep_headerauth": {
    // Defaults to "x-authenticated-user"
    "username_header": "x-authenticated-user",
    // Defaults to "x-authenticated-name"
    "displayname_header": "x-authenticated-name",
    // Defaults to true. Re-check the headers on every HTTP request and on every
    // new socket.io connection (see "Re-validation" below).
    "revalidate": true,
    // Defaults to true. Tie the author to the username from the header instead of
    // to the browser's author token cookie (see "Author identity" below).
    "author_from_username": true
  },
  // ...
}
```

## Re-validation

Etherpad grants access from the session cookie and only runs the `authenticate`
hook again when the session cannot satisfy the request (an `/admin-auth` page a
non-admin session reaches, say). Without re-validation, a browser that has
already logged in as bob keeps being served as bob even after the proxy sends a
header for alice, or no header at all (SSO logged out), because the session
cookie is re-issued on every response.

With `revalidate: true` (the default) the plugin compares the username header
with the user stored in the session. Exactly what is checked, and when:

* **On every HTTP request that Etherpad access-checks** (`preAuthorize` hook):
  if the header names a different user, or is missing, the session user is
  removed. Etherpad then runs the normal authentication flow, which logs the new
  user in, or fails the request when there is no header. A header that is present but cannot be used
  (empty, longer than 255 characters, containing a control character, sent more
  than once) counts as naming somebody else, so it removes the session user too.
  If the header still names the same user, the stored display name is refreshed
  from the current `displayname_header` value, so a changed display name takes
  effect without waiting for the session to end (a missing display name header
  leaves the stored one alone). A session that is not recognised as belonging to
  this plugin is only removed when the header names somebody else or is present
  but unusable; see "Upgrading from 1.1.x and earlier". Note that Etherpad
  answers a few requests before any access check runs -- `GET /pad-socket-token`
  and the bootstrap resources `/padbootstrap-*.min.js`,
  `/timeSliderBootstrap-*.min.js` and `/manifest.json` -- so those are never
  checked by this plugin (they carry no user data).
* **On every new socket.io connection** (`socketio` hook): the handshake of a
  namespace does not go through Etherpad's HTTP access check, so every namespace
  gets its own check, using the same rule as the HTTP check above. That is
  Etherpad's own namespaces (`/`, `/settings`, `/pluginfw/installer`), the
  namespaces that already exist when the hook runs, and the namespaces other
  plugins create later (socket.io announces those with its `new_namespace`
  event); no namespace is ever checked twice. On a namespace another plugin
  creates after the hook ran, socket.io emits that event before the creating
  plugin can register its own middlewares, so the plugin keeps its middleware at
  the end of the namespace's middleware list -- it appends it again whenever
  somebody registers one -- which puts the other plugin's session middleware
  ahead of the check; the namespaces that already existed when the hook ran keep
  their order. A connection whose session user belongs to this plugin but
  whose handshake header is missing, unusable, sent more than once, or names a
  different user is rejected; a connection whose session was created by another
  authentication method is rejected when the header names somebody else or is
  present but unusable. The same check runs again in the namespace's
  `connection` handler, which socket.io calls after all middlewares. That
  handler stays as a fallback for the namespaces where the middleware cannot run
  last (for example a stand-in without socket.io's private middleware list) and
  for the paths that skip the middlewares altogether. A socket whose session
  turns out to be stale there is closed (a pad socket is told that access is
  denied first); sockets that pass are tracked as described below.
* **When an HTTP request shows that the identity changed**: the sockets that are
  already open belong to the previous identity, so they are closed. A pad socket
  is first told that access is denied, so the pad shows its normal "no access"
  state instead of loading forever. Sockets are tracked by the session id they
  connected with, and they are only closed when such an HTTP request arrives:
  **a tab that is left open and sends no further HTTP request keeps working as
  the user who opened it**, until its socket is closed for another reason or the
  page is reloaded.
* **On messages of an existing socket** (`handleMessage` hook, second line of
  defence): a socket keeps the headers of the handshake that opened it, so this
  check compares those with the session user and cannot see an SSO change that
  happened after the handshake. When they do not match, the message is dropped,
  the socket is told that access is denied and the socket is closed. Reloading
  the page goes through the HTTP check above.

Set `"revalidate": false` if your proxy only sends the headers on some requests
(for example only on the initial page load). Turning it off means an existing
session keeps working with whatever identity it was created with: a browser that
stops sending the header, or that gets a header for another user, keeps its old
session until the session expires or the user logs out -- except on the requests
the session cannot satisfy, where Etherpad runs the authentication flow again and
the header is used. That is the behaviour of ep_headerauth 1.1.x and earlier.

## Upgrade notes / behaviour changes

For release notes:

* **Re-validation is on by default.** The proxy must send the username header on
  *every* request it forwards, including the `/socket.io/` requests that open a
  pad connection. If it does not, pads fail to connect and requests are refused
  with 401. Set `"revalidate": false` in `ep_headerauth` to go back to the
  1.1.x behaviour (see "Re-validation").
* **Most users get a new author**: existing sessions are rebuilt on the next
  request (see below), and the author is then mapped from the username, so the
  cursor and the text get a new colour while earlier edits stay attributed to the
  old author. This does not cover a session this plugin cannot recognise as its
  own -- for example the session of a user configured in `settings.users` with a
  `password` or `hash`, or one written by another authentication plugin: such a
  session keeps its token-based author until that user logs in again through the
  header. Set `"author_from_username": false` to keep the token-based authors
  everywhere.
* **Only `is_admin`, `readOnly` and `canCreate` are copied** from a matching
  `settings.users` entry into the session user. Plugins that read other
  per-user properties from `session.user` will no longer see them for
  header-authenticated users.
* **Sessions written by 1.1.x and earlier are rebuilt.** When their header still
  names the same user, the session is kept -- nobody has to log in again -- but
  `req.session.user` is replaced by a freshly built session user: it gains the
  marker this version uses, drops whatever the old version copied out of
  `settings.users` (a `password` or `hash` included) and picks up the properties
  configured now. Such a user gets the new per-username author on their next page
  load. A session whose header is missing or names somebody else is removed like
  any other stale session, so that browser authenticates again. Deleting the
  stored sessions (`sessionstorage:*` records) achieves the same thing
  deterministically.

## Upgrading from 1.1.x and earlier

Versions before this one did not mark the sessions they created, so after an
upgrade those old sessions can only be recognised by inference. An unmarked
session user is treated as one of this plugin's own when either

* it carries positive evidence that Etherpad's built-in password authentication
  did not create it — it still has a `password` property (that path deletes it),
  or its username is a key of `settings.users` whose entry has neither a
  `password` nor a `hash` property at all (a login for such a user would be
  refused). The test is the presence of the property, not its value: an entry
  with `"password": ""` or `"hash": ""` counts as a user that may have logged in
  with a secret, so such a session is left alone when no header arrives and is
  only removed when the header names somebody else — it is never rebuilt.
* its shape matches what an older version stored: the `settings.users` entry
  itself plus `username`, optionally `displayname`, `is_admin`, `readOnly` and
  `canCreate` (exactly the properties core defines for users), plus whatever
  Etherpad adds while browsing pads, and a username that is not a key of
  `settings.users`.

Such sessions are re-validated exactly like new ones: a header for another user,
an unusable header, or no header at all removes them, so those browsers have to
authenticate again. A session whose header still names the same user is kept and
rebuilt in place (see "Upgrade notes"), so its owner is not asked to log in
again; the rebuild is what gives them the new per-username author.

What this cannot rule out:

* A session of a user that **is** configured in `settings.users` **with** a
  secret -- a `password`, or a `hash` in the format plugins such as ep_hash_auth
  use -- whose session user carries no `password` property, is indistinguishable
  from a genuine password login and is left alone. Treating those sessions as our
  own would remove them on every request without a header, which would lock such
  users out of the instance while `revalidate` is on.
* The shape test is a heuristic. A session user of another authentication plugin
  that happens to carry only `username`, optionally `displayname`, `is_admin`,
  `readOnly` or `canCreate`, and a username that is not a key of `settings.users`
  is treated as one of this plugin's own. It is then removed whenever the header is missing or names
  somebody else, which makes that plugin authenticate again — on **every** such
  request, not just once, if your proxy sends no header at all. Give such a
  plugin a session user with an extra property (or run it without this plugin's
  re-validation) if that matters.
* Independently of the above, **any** session — whoever created it — is removed
  when a valid username header names a different user, and a socket.io handshake
  of such a session is rejected. That is what closes stale sessions of privileged
  users after an upgrade; it does not cover a session whose header is simply
  missing (see "Re-validation").

If you want certainty rather than inference, delete the stored sessions when you
upgrade: remove the `sessionstorage:*` records from your session store (all of
them if you can afford to log everybody out) and restart Etherpad. Note that
sessions written by the old version may contain the configured `password`/`hash`
property of the user, because that version put the `settings.users` entry itself
into the session; deleting them also removes those copies.

## Author identity

Since Etherpad 2.7.3 the author token is an HttpOnly cookie, so the author used
for edits comes from the browser rather than from the SSO identity: the same user
on two browsers is two authors, and a different user on the same browser edits as
the previous user's author.

With `author_from_username: true` (the default) the plugin implements Etherpad's
`getAuthorId` hook and maps each username to one author. The same SSO user is
then the same author on every browser and device, and two users sharing a browser
are two authors. Usernames are matched exactly (case-sensitive); the mapper stored
in the database is `headerauth:` followed by the SHA-256 digest of the username,
so the key stays short enough for the SQL backends whatever the length of the
username.

Note that existing users get a new author the first time they connect after this
change: their cursor and text get a new colour, and their earlier edits stay
attributed to their old author. Set `"author_from_username": false` to keep the
old token-based behaviour.

The displayed name is set from the display name header when the user joins a pad,
and any name the user chooses afterwards is overridden with the header's value.

## Security

This plugin trusts the configured headers unconditionally: **any client that can
reach Etherpad directly can choose any username.** Therefore:

* Etherpad's port must not be reachable except through the reverse proxy. Bind
  Etherpad to localhost or a private interface and firewall it accordingly.
* The proxy must strip these headers from incoming client requests, so a client
  cannot inject them, and must set them itself on **every** request it forwards,
  including websocket/socket.io requests. If the proxy drops the headers on some
  requests, use `revalidate: false` (which weakens the guarantees above) or fix
  the proxy configuration.

**A header username that is a key of `settings.users` receives that entry's
configured properties — including `is_admin` — without any password check.** With
`revalidate`/`author_from_username` defaults, an SSO user whose header says
`admin` gets whatever `settings.users.admin` configures. Etherpad's port must
therefore not be reachable by ordinary users at all, and operators must make sure
that no SSO user can obtain such a username (the proxy sets the header from the
authenticated identity, never from a client-supplied value).

Only the documented Etherpad user properties are copied from a matching
`settings.users` entry into the session (`is_admin`, `readOnly`, `canCreate`);
`password`, `hash` and any other property are ignored, so no secret ends up in
the session store or in the logs.

Usernames taken from the header are validated: empty values, values longer than
255 characters, values containing a C0 control character (`\x00-\x1f`) or DEL
(`\x7f`), headers sent more than once
(Node joins repeated headers into one comma-separated string, so `x-authenticated-user:
alice` plus `x-authenticated-user: bob` would arrive as `alice, bob`), and values
naming prototype properties (`__proto__`, `constructor`, `prototype`, `toString`,
...) are rejected and authentication fails. A comma inside a single header value is
not rejected, because LDAP distinguished names used as usernames contain commas.
Header names configured in `settings.json` are lowercased, because Node lowercases
the names of incoming headers.

Non-ASCII names are accepted: Node decodes header bytes as Latin-1, so a UTF-8
name arrives as one character per byte. The **display name** is re-decoded from
those bytes as UTF-8 when that produces different, well-formed text, so a proxy
that sends `X-Authenticated-Name: Weiß` as UTF-8 shows `Weiß` rather than
mojibake; a value that is not valid UTF-8 is kept exactly as received. The
**username** is never re-decoded: it is an identity key, and changing its bytes
would change who existing users are.

## Installation

Install from the Etherpad admin UI (**Admin → Manage Plugins**,
search for `ep_headerauth` and click *Install*), or from the Etherpad
root directory:

```sh
pnpm run plugins install ep_headerauth
```

> ⚠️ Don't run `npm i` / `npm install` yourself from the Etherpad
> source tree — Etherpad tracks installed plugins through its own
> plugin-manager, and hand-editing `package.json` can leave the
> server unable to start.

After installing, restart Etherpad.

## Copyright and License

Copyright © 2020 Richard Hansen <rhansen@rhansen.org>

Licensed under the [Apache License, Version 2.0](LICENSE) (the "License"); you
may not use this file except in compliance with the License. You may obtain a
copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.
