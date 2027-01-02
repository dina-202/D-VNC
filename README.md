# D-VNC

[![Latest release](https://img.shields.io/github/v/release/dina-202/D-VNC)](https://github.com/dina-202/D-VNC/releases/latest)
[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-blue)](LICENSE)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4)

A Windows app to see and control your Raspberry Pi.

![D-VNC's list of Raspberry Pis, with a picture of each one's screen](docs/d-vnc.png)

- **Finds your Pis** on the network, and remembers them with their passwords in Windows
  Credential Manager.
- **Encrypted connections**, with a warning if a Pi's identity ever changes. A Pi that can't
  encrypt its screen can send it through SSH.
- **Full screen** with a toolbar that stays out of the way, zoom, and a picture that reconnects
  by itself.
- **Files**: copy to and from the Pi, or drop a file on the window.
- **Pi health and power**: temperature, load, storage, WiFi signal and speed, restart and shut
  down. D-VNC can also turn on VNC on a Pi that only has SSH.
- **Screenshots and video** of the Pi's screen.
- **AI agents**, if you want: let one work on the Pis you choose. See [below](#agents).

It is made for Raspberry Pi OS. Other VNC servers may work, but aren't tested.

## Download

1. Get `D-VNC-…-windows-x64.zip` from the
   [latest release](https://github.com/dina-202/D-VNC/releases/latest). It needs 64-bit Windows
   10 or 11.
2. Right-click it, choose **Extract All**, and keep the files together.
3. Open `D-VNC.exe`. There is nothing to install.

The program isn't signed, so Windows may say it protected your PC the first time. If you
downloaded it from the page above, choose **More info**, then **Run anyway**.

On the Pi, turn on VNC or SSH in Raspberry Pi Configuration, under Interfaces.

## Build it yourself

You need Windows 10 or 11 (64-bit) and:

1. [Rust](https://rustup.rs), with the Visual Studio C++ build tools it asks for.
2. [Python 3](https://www.python.org/downloads/).
3. [MSYS2](https://www.msys2.org) in its usual folder, `C:\msys64`. For another folder, set
   `MSYS2_ROOT`. Then, in its UCRT64 terminal:

   ```sh
   pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,gnutls,nettle,gmp,pixman,libjpeg-turbo,zlib}
   ```

Then, in PowerShell, in this folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The app is then in the `D-VNC` folder. Keep that folder together: `D-VNC.exe` needs the `engine`
folder beside it.

### Tests

After a build:

```powershell
cd app
$env:DVNC_ENGINE_DIR = (Resolve-Path ..\.build\dist)
cargo test
```

They use a pretend Pi on your own computer: `engine/testserver.cxx` for the screen and
`app/examples/fakepi.rs` for SSH. The file test also needs Git for Windows.

## How it fits together

- `third_party/tigervnc` is the part of TigerVNC that talks to the Pi.
- `engine` turns it into `dvnc_engine.dll`, with a small C interface.
- `app/src` holds the parts without a window: saved devices, passwords, network search, SSH,
  recording. `app/src/desk` connects them to the window.
- `app/ui` is the interface, written in [Slint](https://slint.dev).

Settings and device previews are kept in `%APPDATA%\D-VNC`. Passwords are never in those files.

## Agents

An AI agent on this computer, such as Claude Code, can work on the Pis you switch on under
Agents, over SSH and on their desktop. Copy the prompt there and give it to the agent. The
agent adds `D-VNC.exe --mcp CODE` as a local MCP server, and D-VNC asks you before it lets
it in.

- `app/src/mcp.rs` is that server. It only passes requests to the open app, over a named pipe
  that no other Windows account and no other computer can open.
- `app/src/desk/agents.rs` is the app's side: who may connect, the questions, and Stop.
- `app/src/policy.rs` decides what needs a question. Commands that only read run at once.
  Changes ask, or are allowed for an hour. Deleting, stopping, root and anything near a
  password always ask. With full trust, a switch for each Pi that starts off, nothing asks.
- Everything an agent did or wanted to do is in `agent-log.jsonl` in the settings folder.

What this does not do:

- The policy reads the command's text. It catches mistakes, not an agent that hides what it
  does, for example in a script it was allowed to write.
- D-VNC can't tell what a click will do, so every click counts as a change.
- Passwords are never given to the agent, but the output of a command you allow is.
- A program that runs as you on this computer can read the agent's settings, and the
  connection code in them.

## Help and contributing

Found a problem or have an idea? [Open an issue](https://github.com/dina-202/D-VNC/issues/new/choose).
To change the code, see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems
[privately](SECURITY.md). What changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## Licence

D-VNC is free software under the [GNU GPL, version 3](LICENSE) or later. It is built on
[TigerVNC](third_party/tigervnc/README.md), which is under version 2 or later. The icons are
from [Lucide](app/ui/icons/LICENSE).

D-VNC is not made by, or connected with, Raspberry Pi, RealVNC or TigerVNC.
