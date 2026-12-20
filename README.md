<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
  <img alt="Hushkey. Your agent uses the key. It never sees it." src="docs/assets/hero-dark.png" width="100%">
</picture>

<br><br>

Put `hushkey run` in front of your coding agent. It can use your API keys and never holds one.

Windows 11. One file. No account, no server.

[Install](#install) &nbsp; [Try to steal a key](#try-to-steal-a-key) &nbsp; [What it does not stop](#what-it-does-not-stop) &nbsp; [Commands](#commands)

</div>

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

If you would rather not pipe a script, take `hushkey.exe` from the [latest release](https://github.com/LgcY-v2/hushkey/releases/latest) and put it in a folder on your `PATH`. GitHub builds every release from this repository, and you can check your file:

```powershell
gh attestation verify hushkey.exe --repo LgcY-v2/hushkey
```

## What your agent sees

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/dare-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/dare-light.png">
  <img alt="A program started with hushkey run prints OPENAI_API_KEY and gets a stand-in, then calls the API with it and gets a normal answer" src="docs/assets/dare-dark.png" width="100%">
</picture>

A stand-in looks like your key and is worthless. When the agent sends it to the site the key belongs to, Hushkey puts the real key in on the way out. Sent anywhere else, it stays a stand-in. When the command ends, it is dead.

Nothing in the agent or your code changes. Tools read the same variable they always did.

## Find the keys you forgot

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scan-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/scan-light.png">
  <img alt="hushkey scan lists keys in .env files, agent settings, and Windows variables, each one masked" src="docs/assets/scan-dark.png" width="100%">
</picture>

`hushkey scan` reads the `.env` files in your folder, the settings of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini, Copilot, and Windsurf, and the variables of your Windows account. It writes `hushkey:NAME` where each key stood and changes no other character. `hushkey undo` puts the keys back.

## You allow each key

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/window-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/window-light.png">
  <img alt="The approval window: Claude Code wants python to use OPENAI_API_KEY at api.openai.com, with No, Once, and This project" src="docs/assets/window-dark.png" width="580">
</picture>
</p>

The first time a key is used, a window shows who asks, which key, and the one site it goes to. Hold a button to allow this run, or this agent in this project from now on. Windows supplies every name in that window, so a program cannot call itself something else. Clicks that a program makes up do not count.

## Try to steal a key

`hushkey prove` starts a hostile program as your agent, with all the rights you have, and lets it try. The key is made up and nothing leaves your PC.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/prove-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/prove-light.png">
  <img alt="hushkey prove prints each attempt to take the key and how it was stopped" src="docs/assets/prove-dark.png" width="100%">
</picture>

It ends with code 1 if anything gets through. It runs on every change to this repository and before every release.

## What it does not stop

- **Use at the right site.** While a run lives, the agent can do with a key what the key allows, at that key's site. `--read-only` limits a key to GET and HEAD.
- **Passwords that programs need themselves.** A database password cannot be swapped on the way. Hushkey keeps it out of your files, and the program gets the real one after you approve the run. `hushkey list` marks these.
- **A site that sends your key back in disguise,** such as written backwards. Hushkey hides it in replies as it is and in base64, hex, URL, and JSON form.
- **A fake Hushkey.** An agent can write to your user folder, so it could put another program in the place of `hushkey.exe` and wait for you to start it. Let your agent ask before it writes outside the project.
- **A PIN prompt you did not start.** Windows shows the same prompt for every program, with a sentence the program chooses. One that runs as you can ask for Hushkey's key that way. Enter your PIN only right after you allowed something in Hushkey.
- **Administrators,** and malware that was on your PC first.
- **Keys outside the request headers.** A key that a program sends in the body of a request, or in a WebSocket message, stays a stand-in, and the site refuses it.
- **Copies from before.** Old chats, backups, and Git history keep what they have. After a move, `scan` links to the page where you can replace each key.

## Works with

Anything you can start from a terminal. Your `.env` files and settings keep naming the same variables.

| Started with `hushkey run` | How its requests get the key |
|---|---|
| Claude Code, Codex, and every tool they start | They inherit the stand-ins. Their own sign-in is left alone |
| Node, Python, curl, git, `gh` | Nothing to set up |
| PowerShell, and programs with their own list of certificates | Send the request to the address in `OPENAI_BASE_URL`, or the variable like it for another service |

`cargo test` runs each of these tools against a made-up site. 28 services are known by name, so their keys need no setup. For any other, name the site once: `hushkey add MY_KEY --site api.example.com`. To teach it one for everybody, add [a block to `providers.toml`](CONTRIBUTING.md).

## Which one should you use?

| You want | Take |
|---|---|
| To keep keys from the agents on your Windows PC, with no account and no server | Hushkey |
| A password manager that also does this | [Rowel](https://github.com/fwdai/rowel) |
| The same for a team, on Mac, Linux, or a server | [OneCLI](https://github.com/onecli/onecli) |
| Keys encrypted on disk, and the program may see them | Windows Credential Manager, or any vault that fills variables |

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
| `hushkey lock` | Closes the vault now |
| `hushkey forget NAME` | Deletes a key |
| `hushkey export NAME` | Copies the real key to the clipboard, after you allow it |
| `hushkey recover` | Opens the vault with your recovery code |

`hushkey help COMMAND` shows the options. In scripts, the exit code is the one of the command that ran, 77 if you said no, and 75 if nobody answered.

## Coming from win-dpapi-agent-vault

Hushkey is the next version of it. `hushkey scan` moves the keys of your old vault over and leaves the old file where it is. `exec`, `set`, and `delete` still work. The Python version is under the tag [`v0`](https://github.com/LgcY-v2/hushkey/tree/v0).

One thing changed on purpose: `exec` used to give the program the real key. Now it gives a stand-in.

## Build it yourself

```powershell
git clone https://github.com/LgcY-v2/hushkey
cd hushkey
cargo build --release
cargo test
```

It needs [Rust](https://rustup.rs) with the C++ build tools that its installer offers. Tested on Windows 11 24H2 and newer. Nobody has tried Windows 10 yet, and a company proxy between your PC and the internet is not supported.

How it works inside is in [DESIGN.md](DESIGN.md). What is protected, what is not, and how to report a problem is in [SECURITY.md](SECURITY.md).

## Credits

Made by [LgcY](https://x.com/raiychuu). [fluffysnaff](https://github.com/fluffysnaff) hardened the first version.

[MIT](LICENSE)
