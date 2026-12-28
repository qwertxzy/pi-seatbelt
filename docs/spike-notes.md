# pi-seatbelt spike notes — 2026-12-28

Machine: macOS 27.3.1 (26C91), Apple Silicon, nix + homebrew in PATH.

## Profile mechanics

1. `sandbox-exec` present and functional. Profiles must start
   `(deny default)` then `(import "system.sb")` — our rules after the import
   win (later rules take precedence).
2. **Browse/read split works via `(allow file-read-data (vnode-type
   DIRECTORY))`** + `(allow file-read-metadata)`: `ls`/`find` list anywhere,
   `stat` works anywhere, while `cat`/`grep`/`head`/`file` on content outside
   granted trees → EPERM. (Denying `file-read-data` denies listing too —
   listing IS data; only the vnode-type filter separates them.)
3. Denial wording is uniformly **"Operation not permitted"**.

## Network

4. `(deny network-outbound (remote tcp))` + `(remote udp)`: curl exits 7
   (connect refused) while unix sockets and mach services keep working.
5. `(deny network*)` also breaks AF_UNIX (ssh-agent: "Operation not
   permitted") — not used for /net off.
6. DNS resolves via mDNSResponder (out-of-process mach RPC), so it survives
   net-off; connections still fail. Better than Landlock's ABI lottery.

## Path resolution

7. **Seatbelt matches canonical (symlink-resolved) paths**: `/etc` is a
   symlink to `/private/etc`; a `(subpath "/etc")` rule never matches.
   Baseline carries both spellings.
8. TLS tooling needs `/etc(/private/etc)` readable: curl without it fails
   with an OpenSSL "Auto configuration failed"/bss_file fopen error.
9. `os.tmpdir()` on macOS is `/var/folders/...` — the cwd is ALWAYS added
   to the read+write groups of the profile regardless of location, so a pi
   session in /var/folders temp still works (verified by e2e policy design;
   note writes outside cwd there are still gated).

## Exec baseline

10. PATH binaries live under `/nix/store`, `/opt/homebrew`, `/usr`,
    Apple cryptex dirs — all covered by the read+exec baseline. `~/.nix-profile/bin`
    entries symlink into /nix/store (no extra rule needed).

## Setuid

11. See the "Setuid probe (e2e)" line appended below by the test run.

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)

Setuid probe (e2e): sandbox refused setuid exec (EPERM)
