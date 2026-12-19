# cl-keyring

A Common Lisp library that stores passwords in the native system
keyring.

```lisp
(ql:quickload :cl-keyring)

(keyring:set-password "my-service" "alice" "s3cret")
(keyring:get-password "my-service" "alice")   ; => "s3cret", or NIL
(keyring:get-credential "my-service" "alice") ; => #<CREDENTIAL "alice">
(keyring:get-credential "my-service" nil)     ; first user found
(keyring:delete-password "my-service" "alice")
```

## API

`get-password` returns `NIL` when nothing is stored.
`delete-password` signals `password-delete-error` when nothing is stored.
`get-credential` returns a `credential` (`credential-username`,
`credential-password`), or `NIL`.

Conditions: `keyring-error` is the base. Its subclasses are
`password-set-error`, `password-delete-error`, `init-error`,
`keyring-locked` and `no-keyring-error`.

## Backends

| Backend name | Platform | Implementation |
|---|---|---|
| `secret-service` | Linux, BSD (GNOME Keyring, KeePassXC, ...) | D-Bus, pure Lisp |
| `kwallet6`, `kwallet5` | KDE Plasma | D-Bus, pure Lisp |
| `windows` | Windows | CFFI, Credential Manager |
| `macos` | macOS | CFFI, Keychain (Security framework) |
| `memory` | any | in memory, for tests, never auto-selected |

The best usable backend is chosen on first use, by priority. Set the
environment variable `CL_KEYRING_BACKEND` to a backend name to force one.
To pick one yourself: `(keyring:set-keyring (make-instance 'keyring:memory-backend))`.

Storage layout: the Secret Service uses the attributes `service` and
`username`. KWallet uses one folder per service and one key per user.
Windows stores a service under its own name, and moves a previous user
to the target `username@service` when a second user is added.

## Requirements

See `DEPENDENCIES.txt`. On Linux only SBCL is needed. The D-Bus client
uses `sb-bsd-sockets`, so the Linux backends need SBCL. The Windows and
macOS backends use CFFI and are not tied to one implementation.

## Limitations

- There is no config file. Use `CL_KEYRING_BACKEND` to pick a backend.
- Secret Service: the default collection must already exist.
- Only the session bus is used. Abstract unix sockets are not supported.

## License

cl-keyring is released under the GNU General Public License v3.0.
See `LICENSE`.

If you wish to build proprietary software with this library, contact
me to purchase a license at `jefry.reyes+license` (at) `gmail` (dot) `com`.
