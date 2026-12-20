<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png">
  <img alt="Hushkey. Your agent uses the key. It never sees it." src="docs/assets/hero-dark.png" width="100%">
</picture>

<br><br>

Put `hushkey run` in front of your coding agent. It can use your API keys and never holds one.

Windows 10 and 11. One file. No account, no server.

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

## You decide, once

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/window-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/window-light.png">
  <img alt="The approval window: Claude Code wants python to use OPENAI_API_KEY at api.openai.com, with No, Once, and This project" src="docs/assets/window-dark.png" width="100%">
</picture>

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
- **A site that sends your key back in disguise,** such as written backwards. As it is, Hushkey hides it in replies.
- **Administrators,** and malware that was on your PC first.
- **Copies from before.** Old chats, backups, and Git history keep what they have. After a move, `scan` links to the page where you can replace each key.
