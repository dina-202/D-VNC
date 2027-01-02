# Contributing

Bug reports, ideas and changes are welcome.

## Problems and ideas

Open an [issue](https://github.com/dina-202/D-VNC/issues/new/choose). Issues are public, so leave
out passwords, connection codes and addresses, and check screenshots for them too. Report a
security problem [privately](SECURITY.md) instead.

If the problem is in TigerVNC itself, please still report it here first. D-VNC is a separate
project.

## Changes

1. For anything large, open an issue first, so we can agree on it.
2. [Build D-VNC](README.md#build-it-yourself) and run [the tests](README.md#tests).
3. Run `cargo fmt` in `app`.
4. Open a pull request that says what changed and how you tested it.

Changes to `third_party/tigervnc` should stay small and be listed in
[its README](third_party/tigervnc/README.md).

Your changes are published under the same licence as the files they are in: GPL-3.0-or-later for
D-VNC, GPL-2.0-or-later for TigerVNC.

Please be kind and patient with each other. Comments that aren't may be removed.
