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

Your code and your agent stay as they are. Most tools read the same variable they always did, and [PowerShell needs one more word](#works-with).

## Install

Windows 11, 64-bit, no administrator. Tested on 24H2 and newer.

```powershell
irm https://github.com/LgcY-v2/hushkey/releases/latest/download/install.ps1 | iex
```

Then, in the folder you work in:

```powershell
hushkey scan
hushkey run claude
```

`scan` finds the keys that sit in plain text and offers to move them into a vault. `run` starts your agent with stand-ins in their place.

From then on, put `hushkey run` in front of anything else that needs a key, too, such as `hushkey run npm run dev`, also in the terminal of your editor. A program that you start without it finds the words `hushkey:NAME` in your file, and the site refuses them.

The first move asks for your Windows PIN, face, or fingerprint, and then shows a recovery code to write down. On a PC without [Windows Hello](https://support.microsoft.com/en-us/windows/security/configure-windows-hello), your Windows account alone guards the vault, and any program that runs as you could open it. A PIN is enough to change that.

If you would rather not pipe a script, take `hushkey.exe` from the [latest release](https://github.com/LgcY-v2/hushkey/releases/latest) and put it in a folder on your `PATH`. GitHub builds every release from this repository, and you can check your file before you start it:

```powershell
gh attestation verify hushkey.exe --repo LgcY-v2/hushkey
```

The file has no paid signature yet, so Windows may warn you about it, and Smart App Control can block it.

To update, run the install line again. It closes the vault, so start your agents again afterwards.

## Find the keys you forgot

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scan-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/scan-light.png">
  <img alt="hushkey scan lists keys in .env files, agent settings, and Windows variables, each one masked" src="docs/assets/scan-dark.png" width="100%">
</picture>

`hushkey scan` reads the `.env` files in your folder, the settings of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini, Copilot, and Windsurf, and the variables of your Windows account. Nothing moves before you say yes. It does not look into other files, such as `config.json` or `.env.example`, and skips folders such as `node_modules`, `build`, and `dist`.

Where a key stood, the file then says `hushkey:NAME`. If an MCP server uses the key, `hushkey run` goes in front of that server's command, so Cursor and Claude Desktop work however you start them. The rest of each file stays as it is. Keys that such an app itself sends to a server on the web stay where they are, and the list says so.

`hushkey undo` puts the keys back and keeps what you changed since.

## You allow each key

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/moving-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/moving-light.png">
  <img alt="The approval window: Claude Code wants python to use OPENAI_API_KEY at api.openai.com, with No, Once, and This project. The pointer holds Once until it is full" src="docs/assets/moving-dark.png" width="580">
</picture>
</p>

The first time a key is used, a window shows who asks, which key, and the one site it goes to. Hold **Once** to allow it until this run ends. Hold **This project** to let Claude Code, or whatever you started, use this key at this site from now on in this project, which is the folder with `.git`. Hushkey asks again when the key changes.

A question waits for one minute. Then that request fails, and the window stays, so that you can still allow the key for the project. Say no twice to the same question, and Hushkey refuses it by itself for ten minutes.

The program and its signer come from Windows, so a program cannot call itself something else. Clicks that a program makes up do not count.

## Try to steal a key

`hushkey prove` starts a hostile program as your agent, with all the rights you have, and lets it try. The key is made up, the sites are on your PC, and nothing leaves it. It also tries to open your own vault without you.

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
- **A PIN prompt you did not expect.** Windows shows the same prompt for every program, with a sentence the program chooses. One that runs as you can ask for Hushkey's key that way. Hushkey asks for your PIN when the vault has to open, which is right after you start something with it or at its first use of a key. Cancel any other prompt: you can always try again.
- **Administrators,** and malware that was on your PC first. Start your agent from a normal terminal: one that runs as administrator can read every key.
- **Keys outside the request headers.** In the address, such as `?key=`, in the body, or in a WebSocket message, a key stays a stand-in, and the site refuses it.
- **WSL, Docker, and gRPC.** A program in WSL or in a container gets no key, and neither does one that needs HTTP/2.
- **Other sign-ins.** Files such as `.npmrc`, `.aws\credentials`, and SSH keys stay as they are, and so does the sign-in of the agent itself.
- **Some company networks.** Hushkey uses the proxy in `HTTPS_PROXY`, `ALL_PROXY`, or `HTTP_PROXY`, written as `http://`, `https://`, or `socks5://`. It does not see one that is set only in Windows, and cannot use one that wants a Windows sign-in.
- **Copies from before.** Old chats, backups, and Git history keep what they have. After a move, `scan` links to the pages where you can replace the keys of known services.

The whole list, with the reasons, is in [SECURITY.md](SECURITY.md#where-trust-starts-and-ends-by-design).

## Works with

| Started with `hushkey run` | How its requests get the key |
|---|---|
| Claude Code, Codex, and the tools they start | They inherit the stand-ins |
| Node 22.21+ and 24+, Python, curl, git, `gh` | Nothing to set up |
| PowerShell, Go, and others with their own list of certificates | Send the request to `HUSHKEY_URL`, with the name of the key behind it |

```powershell
irm "$env:HUSHKEY_URL/GITHUB_TOKEN/user" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN" }
```

**Your agent keeps its own sign-in.** `hushkey run claude` leaves `ANTHROPIC_API_KEY` out, and `hushkey run codex` leaves `OPENAI_API_KEY` out, so that a key of your project does not change who pays. To give it one anyway: `hushkey run --with OPENAI_API_KEY codex`.

28 services are known by name, so `scan` knows where their keys may go. For any other, name the site once: `hushkey add MY_KEY --site api.example.com`. To teach Hushkey one for everybody, add [a block to `providers.toml`](CONTRIBUTING.md).

`cargo test` tries Node, Python, curl, git, `gh`, and PowerShell against a made-up site, and skips the ones that are not installed. The agents were tried by hand on 20 December 2026, with a made-up key and the real address of OpenAI: Claude Code 2.1.353 and Codex 0.179.0, also in its own sandbox.

## Hushkey and the others

| | Hushkey | [Rowel](https://github.com/fwdai/rowel) | [keypaste](https://github.com/notinferred/keypaste) | [OneCLI](https://github.com/onecli/onecli) |
|---|---|---|---|---|
| What the command you start gets | A stand-in | The real value with `rowel run`, a placeholder with `rowel proxy` | The real value | Nothing secret on your own computer. A token for the session on a server |
| What you set up for your agent | Nothing | For the proxy, a grant, a header, and the base address | You connect its MCP server | You start it with `onecli run` |
| On Windows | Yes | Yes | Yes | In WSL |
| What you take on | One file | A password manager | A password manager on a KeePass file | Docker or Kubernetes, or an account with them |
| License | MIT | GPL-3.0 | AGPL-3.0 | Apache-2.0 |

Read on their own pages on 20 December 2026. Want a password manager that also does this? Take Rowel or keypaste. A team, or a Mac, Linux, or a server? Take OneCLI.

[Varlock](https://varlock.dev/guides/proxy/) has a preview that also gives agents placeholders, for the sites you name in its schema file. It does not ask you when a key is used, and its page does not name Windows. `op run` from 1Password and `dotenvx run` give the command the real key and hide it in what the command prints.

## Commands

| Command | What it does |
|---|---|
| `hushkey scan` | Finds keys in plain text and offers to move them |
| `hushkey run COMMAND` | Starts a command with stand-ins |
| `hushkey add NAME` | Adds a key. You type it into a window, so it is in no history |
| `hushkey list` | Your keys, how they begin and end, where each one may go, and which ones programs get as they are |
| `hushkey prove` | Lets a hostile program try to take a key |
| `hushkey undo` | Puts the keys of the last scan back |
| `hushkey log` | Who asked for which key, and what you said |
| `hushkey lock` | Closes the vault now. Start your agents again afterwards |
| `hushkey forget NAME` | Deletes a key from the vault. At its site it works until you delete it there |
| `hushkey export NAME` | Copies the real key to the clipboard. You approve it each time. Copy something else afterwards |
| `hushkey hello` | Adds Windows Hello to a vault that was made without it |
| `hushkey recover` | Opens the vault with your recovery code after a new PIN or a repaired PC |

`hushkey help COMMAND` shows the options.

In scripts, `hushkey run` ends with the exit code of the command. If the command did not start, it is 77 because you said no, or 75 because nobody answered. Once it runs, a refused request gets the HTTP status 403, and one that nobody answered gets 503.

### Remove it

1. Run `hushkey undo` until nothing is left to undo. It puts the keys back where `scan` found them.
2. Run `hushkey list`. For each key that you have nowhere else, run `hushkey export NAME` and save it.
3. Run `hushkey lock`, then delete `~\.hushkey` and the entry `~\.hushkey\bin` in your `Path`.

The vault is in that folder. Once it is gone, the recovery code cannot bring the keys back.

### From win-dpapi-agent-vault

The first `hushkey scan` copies the keys of the old vault over. `exec`, `set`, and `delete` still work as other names for `run`, `add`, and `forget`, without the old options. The old file stays, so delete it when your keys work. What changes for your scripts is in the [notes of 1.0.0](https://github.com/LgcY-v2/hushkey/releases/tag/v1.0.0), and the Python version is under the tag [`v0`](https://github.com/LgcY-v2/hushkey/tree/v0).

## Build it yourself

`cargo build --release` and `cargo test`, with [Rust](https://rustup.rs) and the C++ build tools that its installer offers. Tested on Windows 11 24H2 and newer. Nobody has tried Windows 10 yet.

How it works inside is in [ARCHITECTURE.md](ARCHITECTURE.md). What is protected, what is not, and how to report a problem is in [SECURITY.md](SECURITY.md).

## Credits

Made by [LgcY](https://x.com/raiychuu). [fluffysnaff](https://github.com/fluffysnaff) hardened the first version.

[MIT](LICENSE). The licenses of everything inside the program are in `THIRD-PARTY.txt` beside each release.
