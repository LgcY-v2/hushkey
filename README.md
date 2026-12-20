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

A stand-in looks like your key. When the agent sends it to the site the key belongs to, Hushkey puts the real key in on the way out. Anywhere else it is worthless, and when the command ends, it is dead.

<sub>Recorded on a test PC, with a made-up key and a made-up site that answers as api.openai.com.</sub>

Your code and your agent stay as they are. Most tools read the same variable they always did, and [PowerShell needs another address](#works-with). Only a program that needs a password itself, such as one for a database, [gets the real one](#what-it-does-not-stop).

## Install

Windows 11 on an Intel or AMD PC, no administrator. Tested on 24H2 and newer. Nobody has tried Windows 10 or ARM yet.

```powershell
irm https://github.com/LgcY-v2/hushkey/releases/latest/download/install.ps1 | iex
```

Then, in the folder you work in:

```powershell
hushkey scan
hushkey run claude
```

`scan` finds the keys that sit in plain text and offers to move them into a vault. `run` starts your agent with stand-ins in their place. The agent [keeps its own sign-in](#works-with), so who pays for it does not change.

From then on, put `hushkey run` in front of anything else that needs a key, too, such as `hushkey run npm run dev`, also in the terminal of your editor. A program that you start without it finds the words `hushkey:NAME` in your file, and the site refuses them.

The first time you move or add a key, Windows asks for your PIN, face, or fingerprint, and Hushkey shows a recovery code to write down. On a PC without [Windows Hello](https://support.microsoft.com/en-us/windows/security/configure-windows-hello), your Windows account alone guards the vault, and any program you start could open it, your agent too. To change that, set up a PIN in Windows and run `hushkey hello`.

If you would rather not pipe a script, take `hushkey.exe` from the [latest release](https://github.com/LgcY-v2/hushkey/releases/latest) and put it in a folder on your `PATH`. GitHub builds every release from this repository, and you can check the file before you start it:

```powershell
gh attestation verify hushkey.exe --repo LgcY-v2/hushkey
```

The file is not signed yet, so Windows may warn you about it, and Smart App Control can block it. To update, run the install line again. It closes the vault, so start your agents again afterwards. If you placed the file yourself, quit your agents, run `hushkey lock`, and put the new file in its place.

## Find the keys you forgot

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scan-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/scan-light.png">
  <img alt="hushkey scan lists keys in .env files, agent settings, and Windows variables, each one masked" src="docs/assets/scan-dark.png" width="100%">
</picture>

`hushkey scan` reads the `.env` files in your folder, the settings of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini, Copilot, and Windsurf, with the backups Claude Code makes of them, and the variables of your Windows account. Nothing moves before you say yes. It does not look into other files, such as `config.json` or `.env.example`, and skips folders such as `node_modules`, `build`, and `dist`.

Where a key stood, the file then says `hushkey:NAME`. If an MCP server uses the key, `hushkey run` goes in front of that server's command, so Cursor and Claude Desktop work however you start them. Quit them once and open them again after a move. The rest of each file stays as it is. A key that a desktop app itself, such as Cursor or Claude Desktop, sends to an MCP server on the web stays where it is, and the list says so.

`hushkey undo` puts the keys back, keeps what you changed since, and names each place that it could not restore.

## You allow each key

<p align="center">
<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="docs/assets/window-dark.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/window-light.png">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/moving-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/moving-light.png">
  <img alt="The approval window: Claude Code wants python to use OPENAI_API_KEY at api.openai.com, with No, Once, and This project. The pointer holds Once until it is full" src="docs/assets/moving-dark.png" width="580">
</picture>
</p>

The first time a key is used, a window shows who asks, which key, and the one site it goes to. Hold **Once** to allow it until this run ends. Hold **This project** to let Claude Code, or whatever you started, use this key at this site from now on in this project. That is the nearest folder with `.git`, or the one you started in. Hushkey asks again when the key changes.

A question waits for one minute. Then that request fails, and the window stays, so that you can still allow the key for the project. Say no twice to the same question within ten minutes, and Hushkey answers no by itself until they are over.

The program and its signer come from Windows, so a program cannot call itself something else. Clicks and keys that a program makes up do not count. Most remote-control tools and the on-screen keyboard make them up too, so answer at the PC itself.

## Try to steal a key

`hushkey prove` starts a hostile program as your agent, with all the rights you have, and lets it try. The key is made up, the sites are on your PC, and nothing leaves it. It also tries to open your own vault without you.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/prove-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/prove-light.png">
  <img alt="hushkey prove prints each attempt to take the key and how it was stopped" src="docs/assets/prove-dark.png" width="100%">
</picture>

It ends with code 1 if one of the ten attempts gets through or could not be made. What it says about your own vault is separate. GitHub runs it on every pull request, every change to `main`, and before every release.

## What it does not stop

- **Use at the right site.** While a run lives, the agent can do with a key what the key allows, at that key's site, and that can cost money. `--read-only` limits a key to GET and HEAD. `--every-time` makes each request wait for your yes and your PIN, face, or fingerprint. The recovery code does not bring such a key back. If you forget your PIN and reset it, you add such a key again, from your own copy or as a new one from its site.
- **Passwords that programs need themselves.** A database password cannot be swapped on the way. Hushkey keeps it out of your files, and the program gets the real one after you approve the run. If its `.env` file is in a folder below the one you start in, start the program in that folder with `hushkey run` in front, and tell your agent to do the same.
- **Administrators,** and malware that was on your PC first. They can read every key, and so can an agent that you start from an administrator's terminal. Use a normal one.
- **A program that fools you.** Your agent has your rights, so it could put another file in the place of `hushkey.exe`, or ask for your PIN with a sentence of its own. Let it ask before it writes outside the project. Cancel a PIN prompt that comes out of nowhere: Hushkey shows one only right after you start something with it, at the first use of a key, or after you hold a button in its window.
- **Keys outside the request headers.** In the address, such as `?key=`, in the body, or in a WebSocket message, a key stays a stand-in, and the site refuses it. A program that needs HTTP/2 at the site of a key, such as one with gRPC, gets no answer there.
- **WSL and Docker.** A program there gets no key. After a move, a container that reads your `.env` finds the words `hushkey:NAME`. `hushkey export NAME` gives you the key to put back.
- **Copies from before.** Old chats, other backups, and Git history keep what they have. After a move, `scan` links to the pages where you can replace the keys of known services.

The whole list, with the reasons, is in [SECURITY.md](SECURITY.md#where-trust-starts-and-ends-by-design).

## Works with

| Started with `hushkey run` | How its requests get the key |
|---|---|
| Claude Code, Codex, and the tools they start | They inherit the stand-ins |
| Node 22.21+ and 24.5+, Python, curl, git, `gh` | Nothing to set up |
| PowerShell, Java, older Node, most programs written in Go, and others that ignore `HTTPS_PROXY` or keep their own list of certificates | Send the request to `HUSHKEY_URL`, with the name of the key behind it |

```powershell
irm "$env:HUSHKEY_URL/GITHUB_TOKEN/user" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN" }
```

If a site refuses a key that stands in a header, and `hushkey log` has no line for it, the request went past Hushkey. Send it to `HUSHKEY_URL`, as in the last row.

**Your agent keeps its own sign-in.** Claude Code does not get an `ANTHROPIC_API_KEY` from your vault, and Codex no `OPENAI_API_KEY`, so a key of your project does not change who pays. A program that the agent starts can use it all the same if it reads your `.env` file itself: within a run, `hushkey:NAME` works like the stand-in. To give the key to the agent and to everything it starts: `hushkey run --with OPENAI_API_KEY codex`. Do that also if Codex signed in with a Windows variable that `scan` moved. The run reminds you. A plain key that your terminal already has reaches the agent as before.

[29 services](providers.toml) are known by name, so `scan` knows where their keys may go. For any other, name the site once: `hushkey add MY_KEY --site api.example.com`. To teach Hushkey one for everybody, add [a block to that file](CONTRIBUTING.md).

Claude Code 2.1.353 and Codex 0.179.0 each ran a command through Hushkey on 20 December 2026, with a made-up key and the real address of OpenAI. The [tests](CONTRIBUTING.md#change-the-program) try Node, Python, curl, git, `gh`, and PowerShell.

## Hushkey and the others

| | Hushkey | [Rowel](https://github.com/fwdai/rowel) | [keypaste](https://github.com/notinferred/keypaste) | [OneCLI](https://github.com/onecli/onecli) |
|---|---|---|---|---|
| What the command you start gets | A stand-in | The real value with `rowel run`, a placeholder with `rowel proxy` | The real value | Nothing secret on your own computer. A token for the session on a server |
| What you set up for your agent | Nothing. You start it with `hushkey run` | For the proxy, a grant, a header, and the base address | You connect its MCP server | Nothing. You start it with `onecli run` |
| On Windows | Yes | Yes | Yes | In WSL |
| What you take on | One file | A password manager | A password manager on a KeePass file | Docker or Kubernetes, or an account with them |
| License | MIT | GPL-3.0 | AGPL-3.0 | Apache-2.0 |

Read on their own pages on 20 December 2026. For a password manager that also does this, take Rowel or keypaste. For a team, a Mac, Linux, or a server, take OneCLI.

[Varlock](https://varlock.dev/guides/proxy/) has a preview that also gives agents placeholders, for the sites you name in its schema file. It does not ask you when a key is used. `op run` from 1Password and `dotenvx run` give the command the real key. They hide it in what the command prints, dotenvx only once you switch that on.

## Commands

| Command | What it does |
|---|---|
| `hushkey scan` | Finds keys in plain text and offers to move them |
| `hushkey run COMMAND` | Starts a command with stand-ins |
| `hushkey add NAME` | Adds a key. You type it into a window, so it is in no history |
| `hushkey list` | Your keys, masked, with where each one may go and which ones programs get as they are |
| `hushkey prove` | Lets a hostile program try to take a key |
| `hushkey undo` | Puts the keys of the last scan back |
| `hushkey log` | Who asked for which key lately, and what you said |
| `hushkey lock` | Closes the vault now. Start your agents again afterwards |
| `hushkey forget NAME` | Deletes a key from the vault. At its site it works until you delete it there |
| `hushkey export NAME` | Copies the real key to the clipboard. You approve it each time. Copy something else afterwards |
| `hushkey hello` | Adds Windows Hello to a vault that was made without it |
| `hushkey recover` | Opens the vault with your recovery code after you reset your PIN or had the PC repaired |

`hushkey help COMMAND` shows the options, and what `hushkey run` returns in a script.

### Remove it

1. Run `hushkey undo` until nothing is left to undo. It puts the keys back where `scan` found them, and names each place where it could not. Put the key in there yourself, with `hushkey export NAME`.
2. Run `hushkey list`. For each key that you have nowhere else, run `hushkey export NAME` and save it.
3. Quit your agents and editors and run `hushkey lock`. Then delete the folder `~\.hushkey`, and `~\.hushkey\bin` from your `Path`: press Start, type `environment`, and open the variables for your account.

The vault is in that folder. Once it is gone, the recovery code cannot bring the keys back.

### From win-dpapi-agent-vault

That was the Python tool in this repository, until Hushkey replaced it. The first `hushkey scan` copies the keys of the old vault over and names those that it left out or that need a site. The old file stays until you delete it, so look through both lists first and add what you still need. `exec`, `set`, and `delete` still work as other names for `run`, `add`, and `forget`, without the old options. What changes for your scripts is in the [notes of 1.0.0](https://github.com/LgcY-v2/hushkey/releases/tag/v1.0.0), and the Python version is under the tag [`v0`](https://github.com/LgcY-v2/hushkey/tree/v0).

## Build it yourself

`cargo build --release` and `cargo test`, with [Rust](https://rustup.rs) and the C++ build tools that its installer offers.

How it works inside is in [ARCHITECTURE.md](ARCHITECTURE.md). What is protected, what is not, and how to report a problem is in [SECURITY.md](SECURITY.md).

## Credits

Made by [LgcY](https://x.com/raiychuu). [fluffysnaff](https://github.com/fluffysnaff) hardened the first version.

[MIT](LICENSE). The licenses of what the program is made of are in `THIRD-PARTY.txt` beside each release.
