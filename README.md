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
    // socket.io message (see "Re-validation" below).
    "revalidate": true,
    // Defaults to true. Tie the author to the username from the header instead of
    // to the browser's author token cookie (see "Author identity" below).
    "author_from_username": true
  },
  // ...
}
```

## Re-validation

Etherpad grants access from the session cookie and only calls the `authenticate`
hook when there is no session user. Without re-validation, a browser that has
already logged in as bob keeps being served as bob even after the proxy sends a
header for alice, or no header at all (SSO logged out), because the session
cookie is re-issued on every response.

With `revalidate: true` (the default) the plugin compares the username header
with the user stored in the session:

* On every HTTP request (`preAuthorize` hook): if the header names a different
  user, or is missing, the session user is removed. Etherpad then runs the normal
  authentication flow, which logs the new user in, or fails the request when
  there is no header. If the header still names the same user, the stored display
  name is refreshed from the current `displayname_header` value, so a changed
  display name takes effect without waiting for the session to end (a missing
  display name header leaves the stored one alone). Sessions created by other
  authentication methods are never touched.
* On every socket.io message (`handleMessage` hook): if the headers of the
  handshake that opened the socket do not match the session user, the message is
  dropped and a warning is logged. Reloading the page goes through the HTTP check
  above.

Set `"revalidate": false` if your proxy only sends the headers on some requests
(for example only on the initial page load). Turning it off means an existing
session keeps working with whatever identity it was created with: a browser that
stops sending the header, or that gets a header for another user, keeps its old
session until the session expires or the user logs out. That is the behaviour of
ep_headerauth 1.1.x and earlier.

## Upgrading from 1.1.x and earlier

Versions before this one did not mark the sessions they created, so after an
upgrade those old sessions cannot be told apart from sessions of other
authentication methods with certainty. The plugin treats an unmarked session user
as one of its own when it looks like the object an older version stored (only a
username, optionally a display name, optionally `is_admin`, plus whatever
Etherpad adds while browsing pads) **and** the username is not a key of
`settings.users`. Such sessions are re-validated exactly like new ones: a header
for another user, or no header at all, removes them, so those browsers have to
authenticate again once. A session that survives the upgrade unchanged keeps its
current author until its identity changes (which forces a new login), so no edit
is re-attributed by the upgrade itself.

Sessions of users that are keys of `settings.users` — the users of Etherpad's
built-in password authentication — are left alone, so password logins survive the
upgrade. If you run another authentication plugin next to this one, its session
users are only left alone when they carry more than the properties listed above;
otherwise they may be asked to authenticate again once as well.

## Author identity

Since Etherpad 2.7.3 the author token is an HttpOnly cookie, so the author used
for edits comes from the browser rather than from the SSO identity: the same user
on two browsers is two authors, and a different user on the same browser edits as
the previous user's author.

With `author_from_username: true` (the default) the plugin implements Etherpad's
`getAuthorId` hook and maps each username to one author. The same SSO user is
then the same author on every browser and device, and two users sharing a browser
are two authors.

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

Usernames taken from the header are validated: empty values, values longer than
255 characters, values containing control characters, headers sent more than once
(Node joins repeated headers into one comma-separated string, so `x-authenticated-user:
alice` plus `x-authenticated-user: bob` would arrive as `alice, bob`), and values
naming prototype properties (`__proto__`, `constructor`, `prototype`, `toString`,
...) are rejected and authentication fails. A comma inside a single header value is
not rejected, because LDAP distinguished names used as usernames contain commas.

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
