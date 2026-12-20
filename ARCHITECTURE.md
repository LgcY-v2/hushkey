# How Hushkey works

One program, `hushkey.exe`, plays three parts. Each runs as its own process.

| Part | Started by | Holds |
|---|---|---|
| The command, `hushkey run claude` | You | Stand-ins, and a password that the program needs itself |
| The helper | Windows, when a command needs it | The open vault, in memory |
| The window | The helper, when it has a question | The question. A key only while you type one, and the recovery code while it shows it |

## Why the helper is started by Windows

Windows gives the program that starts another one full rights over it. If your terminal started the helper, anything in your terminal could read the keys out of its memory. So the command asks Windows Management Instrumentation (WMI) to start it, in two steps: a first process that nobody can open starts the helper, suspended, gives it a token it can work with, and only then lets it run. The helper is born with an access list that lets Windows do everything and you only see it, wait for it, and end it. No other program of your account can read its memory, copy its handles, start a thread in it, or change that list.

Closing a process after it has started leaves a gap. A watcher that looked for new processes got in every time. The helper is closed before its first instruction, and so is the window it opens. `cargo test` starts both while a hostile program tries to open every new process.

The helper loads only libraries that Microsoft signed, writes no crash dumps, and ends if it panics.

## What happens to a request

1. `hushkey run` reads the `hushkey:NAME` entries in the `.env` and settings files of the project and in the settings of the agent you start, and asks the helper for a stand-in for each. Variables come only from the folder you are in and those above it, as far as the project goes. From the folders below, it takes the names alone, because a program there reads its own file and sends what stands in it. A stand-in has the public beginning of the key, such as `sk-proj-`, then the word `hushkey`, so that nobody takes it for a real key, and then at least 22 random letters and digits. It is as long as the key, or longer if the key is short.
2. The helper opens a port on `127.0.0.1` for this run only. It serves two ways in: an HTTPS proxy with a certificate that only this command trusts, and an address for each key, for programs that do not accept that certificate. The address is `HUSHKEY_URL` with the name of the key behind it, and leads to the first site of that key. `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` get it too, unless you set them, or the program is an agent that signs in to that site by itself. `gh` accepts neither way and gets a local socket.
3. For each connection, the helper asks Windows which process is at the other end, and whether it belongs to this run. Everything a run starts is held in one job object. Windows takes programs from the Microsoft Store out of it, so those count through the program that started them.
4. The helper swaps the stand-in for the key only if the site, the place in the request (such as `Authorization: Bearer`), and the method are the ones the key is set to. Anything else is refused or passes unchanged, with the stand-in in it.
5. The reply streams back. If the key appears in it, the stand-in takes its place, also when it is split over two chunks, compressed, or written in base64, hex, URL, or JSON form.
6. When the command ends, the port closes and the stand-ins are dead.

## The vault

`~\.hushkey\vault.json` holds names, sites, rules, and the length of each key and what `hushkey list` shows of it (its public beginning and last four letters) in plain text, and each key encrypted with ChaCha20-Poly1305. A key is bound to its name, its sites, and its rules. Change any of them in the file and the key no longer opens.

Two things can open the vault, each by itself: a key that Windows uses only after your PIN, face, or fingerprint, and your recovery code. Without Windows Hello there is no code, and only your Windows account protects the vault. Then a program that runs as you can open the file itself, and `hushkey prove` says so.

Once open, the vault serves every run until you lock it or sign out of Windows.

## Moving a key, and moving it back

`hushkey scan` finds keys by position and changes only those bytes, and the start command of an MCP server that uses one. First the key goes into the vault, with a list of the files that will change. Then each file is replaced in one step, and the old version stays beside it until the vault has shown that it can open the key. If the PC stops halfway, the key is in the file, in the vault, or in both, and `hushkey undo` finishes from the list. A key that undo could not write back exactly is not moved at all, and the report names it.

`hushkey undo` follows one rule. A file that is as the move left it gets its old bytes back. In any other file, each `hushkey:NAME` that the move wrote becomes the key again, wherever that value stands by now. So it does not matter that an agent wrote its settings anew or that you added a line on top. The same words in an old chat stay words, and a reference that was in its place before the move stays one. If a line was changed or renamed so that nothing tells an earlier reference from one that the move wrote, both stay and the report names them. `hushkey run` goes away from an MCP server it was put in front of once nothing in that server names a key. If you copied or renamed the server since, the report tells you where to take it away.

Undo writes a key only where the file still means the same afterwards. A password with a `#` or a quote in it goes back into an `.env` file between the quotes it had, because programs do not agree on how to read it between others. What cannot go back, such as a key you deleted, is named and holds nothing else up. A file that another program has open, or that has a mistake in it, waits for the next `hushkey undo`, and the report says what to do. The vault forgets the move only after the report is on your screen.

## The window

The helper asks Windows which program made the request, who signed it, and what it was started with. The program that asks cannot answer for itself. The folder is the project: the nearest one with `.git`, from the folder where you started `hushkey run` upward, or that folder itself. For a key that is handed over, the program is the one `hushkey run` is about to start, because nothing has asked yet. Arguments are shortened, and cleaned of what looks like a secret and of characters that could change how the text looks. A window closes when the command that needs it is gone, for example because you closed the terminal. Only a question that has been open for a minute stays, so that you can come back and allow the key for this project.

You allow by holding a button. Only input that Windows marks as coming from a real keyboard, mouse, or screen counts. Windows marks what a program sends, also when that is a remote-control tool. Letters in a path that nobody can see stand there as their number, such as `[U+200D]`.

The prompt of Windows Hello belongs to the window in front. Windows does not allow that for a window with more rights, such as an administrator's terminal, and would open the prompt behind it. There, Hushkey puts an invisible window of its own on top. When the prompt follows one of Hushkey's windows, that window passes on the right to come to the front as it closes, so the PIN goes into the prompt and not into the terminal. It closes only after the key or button is up, because Windows would give the repeats of a held key to the terminal.

Windows gives no way to take its prompt back. When the command behind it ends, the prompt stays until you answer or cancel it, and the next command waits for that. A PIN that comes late can open the vault, but it gives no key away, and a late cancel is not a no.

## Choices and what they cost

| Choice | Instead of | Cost |
|---|---|---|
| Swap keys on the way out | Filling variables with the real key, as the old version did | A program that needs the key itself, such as a database client, gets it handed over |
| Ask at the first use | Asking when the command starts | The first request waits for you |
| One program, no service | A Windows service with its own account | Needs no administrator. An administrator can still get in |
| Change bytes in your files where they stand | Parsing and writing the file again | More code in `scan`. Your comments, order, and line endings stay |
| Drop everything when the helper ends | Remembering runs | After `hushkey lock`, start the agent again |

## Where things are

| Folder or file | What is in it |
|---|---|
| `src/run.rs`, `src/start.rs` | The command, and how it reaches the helper |
| `src/helper.rs`, `src/session.rs` | The helper, and one run inside it |
| `src/gate.rs`, `src/swap.rs`, `src/cert.rs` | Requests, the swap, and the certificate of a run |
| `src/vault.rs`, `src/hello.rs` | The vault, and Windows Hello |
| `src/ask.rs`, `src/who.rs`, `src/window/` | Questions, who asks, and the window |
| `src/scan/`, `providers.toml` | Finding and moving keys, and the known services |
| `src/prove.rs` | The hostile program |
| `tests/core.rs`, `src/scan/tests.rs`, and the end of most files | The promises above, as checks that fail without their protection. [SECURITY.md](SECURITY.md#windows-hello-by-design) says how to check Windows Hello itself |
