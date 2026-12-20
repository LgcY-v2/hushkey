<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
  <img alt="Hushkey. Your agent uses the key. It never sees it." src="docs/assets/hero-dark.png" width="100%">
</picture>

<br>

Put `hushkey run` in front of your coding agent. It can use your API keys and never holds one.

Windows 11. One file. No account, no server.

[Install](#install) &nbsp; [Try to steal a key](#try-to-steal-a-key) &nbsp; [What it does not stop](#what-it-does-not-stop) &nbsp; [Commands](#commands)

</div>

## What your agent sees

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dare-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/dare-light.png">
  <img alt="A program started with hushkey run prints OPENAI_API_KEY and gets a stand-in, then calls the API with it and gets a normal answer" src="docs/assets/dare-dark.png" width="100%">
</picture>

A stand-in looks like your key and is worthless. When the agent sends it to the site the key belongs to, Hushkey puts the real key in on the way out. Sent anywhere else, it stays a stand-in. When the command ends, it is dead.

<sub>Recorded on a test PC, with a made-up key and a made-up site that answers as api.openai.com.</sub>

Nothing in the agent or your code changes. Tools read the same variable they always did.

## Install

```powershell
irm https://github.com/LgcY-v2/hushkey/releases/latest/download/install.ps1 | iex
```

Then, in the folder you work in:

```powershell
hushkey scan
hushkey run claude
```

`scan` finds the keys that sit in plain text and moves them into a vault. `run` starts your agent, or anything else, with stand-ins in their place.

The file is not signed yet, so Windows may warn you about it, and Smart App Control can block it.

If you would rather not pipe a script, take `hushkey.exe` from the [latest release](https://github.com/LgcY-v2/hushkey/releases/latest) and put it in a folder on your `PATH`. GitHub builds every release from this repository, and you can check your file:

```powershell
gh attestation verify hushkey.exe --repo LgcY-v2/hushkey
```

## Find the keys you forgot

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scan-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/scan-light.png">
  <img alt="hushkey scan lists keys in .env files, agent settings, and Windows variables, each one masked" src="docs/assets/scan-dark.png" width="100%">
</picture>

`hushkey scan` reads the `.env` files in your folder, the settings of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini, Copilot, and Windsurf, and the variables of your Windows account. It writes `hushkey:NAME` where each key stood. If an MCP server uses one, it also puts `hushkey run` in front of that server's command, so Cursor and Claude Desktop work however you start them. Keys that such an app itself sends to a server on the web stay where they are, and the list says so. Nothing else in a file changes. `hushkey undo` puts the keys back and keeps what you changed since.

## You allow each key

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/moving-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/moving-light.png">
  <img alt="The approval window: Claude Code wants python to use OPENAI_API_KEY at api.openai.com, with No, Once, and This project. The pointer holds Once until it is full" src="docs/assets/moving-dark.png" width="580">
</picture>
</p>

The first time a key is used, a window shows who asks, which key, and the one site it goes to. Hold a button to allow this run, or this program in this project until you change the key. The program and its signer come from Windows, so a program cannot call itself something else. Clicks that a program makes up do not count.

## Try to steal a key

`hushkey prove` starts a hostile program as your agent, with all the rights you have, and lets it try. The key is made up and nothing leaves your PC.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/prove-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/prove-light.png">
  <img alt="hushkey prove prints each attempt to take the key and how it was stopped" src="docs/assets/prove-dark.png" width="100%">
</picture>

It ends with code 1 if anything gets through or could not be tried. It runs on every change to this repository and before every release.

## What it does not stop

- **Use at the right site.** While a run lives, the agent can do with a key what the key allows, at that key's site. `--read-only` limits a key to GET and HEAD.
- **Passwords that programs need themselves.** A database password cannot be swapped on the way. Hushkey keeps it out of your files, and the program gets the real one after you approve the run. `hushkey list` marks these.
- **A site that sends your key back in disguise,** such as written backwards. Hushkey hides it in replies as it is and in base64, hex, URL, and JSON form.
- **A fake Hushkey.** An agent can write to your user folder, so it could put another program in the place of `hushkey.exe` and wait for you to start it. Let your agent ask before it writes outside the project.
- **A PIN prompt you did not start.** Windows shows the same prompt for every program, with a sentence the program chooses. One that runs as you can ask for Hushkey's key that way. Enter your PIN only right after you allowed something in Hushkey.
- **Administrators,** and malware that was on your PC first. Start your agent from a normal terminal: one that runs as administrator can read every key.
- **Keys outside the request headers.** A key that a program sends in the body of a request, or in a WebSocket message, stays a stand-in, and the site refuses it.
- **Some company networks.** Hushkey uses the proxy in `HTTPS_PROXY`, `ALL_PROXY`, or `HTTP_PROXY`, written as `http://`, `https://`, or `socks5://`. It does not see one that is set only in Windows, and cannot use one that wants a Windows sign-in.
- **Copies from before.** Old chats, backups, and Git history keep what they have. After a move, `scan` links to the page where you can replace each key.

## Works with

Anything you can start from a terminal. Your `.env` files and settings keep naming the same variables.

| Started with `hushkey run` | How its requests get the key |
|---|---|
| Claude Code, Codex, and every tool they start | They inherit the stand-ins. Their own sign-in is left alone |
| Node, Python, curl, git, `gh` | Nothing to set up |
| PowerShell, and programs with their own list of certificates | Send the request to the address in `OPENAI_BASE_URL`, or the variable like it for another service |

`cargo test` runs all of these except the two agents against a made-up site. The agents were tried by hand on 20 December 2026, with a made-up key and the real address of OpenAI: Claude Code 2.1.353 and Codex 0.179.0, also in its own sandbox. 28 services are known by name, so `scan` knows where their keys may go. For any other, name the site once: `hushkey add MY_KEY --site api.example.com`. To teach it one for everybody, add [a block to `providers.toml`](CONTRIBUTING.md).

## Hushkey and the others

| | Hushkey | [Rowel](https://github.com/fwdai/rowel) | [Keypaste](https://github.com/notinferred/keypaste) | [OneCLI](https://github.com/onecli/onecli) |
|---|---|---|---|---|
| What the command you start holds | A stand-in | The real value with `rowel run`, a placeholder with `rowel proxy` | The real value | A token of its own |
| What you change in your agent and tools | Nothing | For the proxy, a grant, a header, and the base address | You connect its MCP server | Its own command starts the agent |
| On Windows | Yes | Yes | Yes | In WSL |
| What you take on | One file | A password manager | A password manager on a KeePass file | Docker, or an account with them |
| License | MIT | GPL-3.0 | AGPL-3.0 | Apache-2.0 |

Read on their own pages on 20 December 2026. Want a password manager that also does this? Take Rowel or Keypaste. A team, or a Mac, Linux, or a server? Take OneCLI.

## Commands

| Command | What it does |
|---|---|
| `hushkey scan` | Finds keys in plain text and offers to move them |
| `hushkey run COMMAND` | Starts a command with stand-ins |
| `hushkey add NAME` | Adds a key. You type it into a window, so it is in no history |
| `hushkey list` | Keys, what they begin with, and where they may go |
| `hushkey prove` | Lets a hostile program try to take a key |
| `hushkey undo` | Puts the keys of the last scan back |
| `hushkey log` | Who used which key, and when |
| `hushkey lock` | Closes the vault now. Start your agents again afterwards |
| `hushkey forget NAME` | Deletes a key |
| `hushkey export NAME` | Copies the real key to the clipboard. You approve it each time |
| `hushkey recover` | Opens the vault with your recovery code, and lists the keys you have to add again |

`hushkey help COMMAND` shows the options. In scripts, the exit code is the one of the command that ran, 77 if you said no, and 75 if nobody answered.

To remove Hushkey, repeat `hushkey undo` until nothing is left to undo, `hushkey export` the keys you added yourself, and delete `~\.hushkey`.

The commands `exec`, `set`, and `delete` of win-dpapi-agent-vault still work, and `hushkey scan` brings the old vault over. `exec` now gives the program a stand-in, not the real key. The Python version is under the tag [`v0`](https://github.com/LgcY-v2/hushkey/tree/v0).

## Build it yourself

`cargo build --release` and `cargo test`, with [Rust](https://rustup.rs) and the C++ build tools that its installer offers. Tested on Windows 11 24H2 and newer. Nobody has tried Windows 10 yet.

How it works inside is in [DESIGN.md](DESIGN.md). What is protected, what is not, and how to report a problem is in [SECURITY.md](SECURITY.md).

## Credits

Made by [LgcY](https://x.com/raiychuu). [fluffysnaff](https://github.com/fluffysnaff) hardened the first version.

[MIT](LICENSE). The licenses of everything inside the program are in `THIRD-PARTY.txt` beside each release.
