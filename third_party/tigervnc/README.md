# TigerVNC

D-VNC's connection engine is [TigerVNC](https://github.com/TigerVNC/tigervnc), at commit
`5a35119f`. This folder holds only the parts D-VNC uses: `common`, and the keyboard and sound
code from `vncviewer`.

TigerVNC is Copyright (C) 1999-2026 AT&T Laboratories Cambridge, RealVNC Ltd., TightVNC Group,
Constantin Kaplinsky, D. R. Commander, Cendio AB, Red Hat, Inc., the TigerVNC team and others.
Each file names its authors. It is under the GNU GPL, version 2 or later, see `LICENCE.TXT`.

Changed for D-VNC, in 2026 and 2027:

- `CMakeLists.txt` is a short one that builds just these parts, for Windows.
- `common/rdr/RandomStream.cxx` and `.h` take random numbers from Windows' `BCryptGenRandom`,
  which makes encrypted connections open faster. `common/rdr/CMakeLists.txt` links it.
- `common/network/TcpSocket.cxx` no longer reads before the start of an address.

D-VNC is a separate project. Please report its problems here, not to TigerVNC.
