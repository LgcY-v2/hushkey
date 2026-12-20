# Security

## Report a problem privately

Open [Report a vulnerability](https://github.com/LgcY-v2/hushkey/security/advisories/new).
If the form is unavailable, [ask for a private contact](https://github.com/LgcY-v2/hushkey/issues/new?template=contact.md) and nothing else.
Keep details out of public issues, discussions, and pull requests.

Include your Windows build, Hushkey version, the command with fake values, what you expected, and what happened.
Leave out real keys, recovery codes, vault files, settings, and unedited logs.
If a key may have escaped, replace it at the site it belongs to and look at what it was used for.

## What a stand-in protects

Run `cargo test` on Windows. The following checks use fake keys.

| Check | What it covers |
| --- | --- |
| `a_request_carries_the_real_key_and_the_program_never_has_it` | The site gets the key. The program has a stand-in of the same length. |
| `requests_that_must_not_carry_a_key` | Another site, another header, and a key of another service get nothing. |
| `a_program_outside_the_run_gets_nothing` | A program that knows the address and the stand-in, but was started by someone else, is refused. |
| `windows_starts_the_helper_and_nobody_gets_in` | A program that tries to open the real helper and its window from their first moment gets no rights over them. |
| `a_key_is_deleted_or_replaced_only_after_a_yes` | Deleting or replacing a key asks first. |
| `a_vault_changed_by_someone_else_sends_nothing` | A key whose site was changed in the file stays locked. |
| `libraries_beside_the_exe_are_ignored` | A library planted beside `hushkey.exe` is not loaded when it starts. |
| `replies_that_repeat_the_key_are_cleaned` | A key that the site sends back becomes the stand-in again, also in compressed replies. |
| `hides_the_key_at_every_split` | A key that arrives in pieces becomes the stand-in, wherever it is cut. |
| `hides_the_key_in_common_encodings` | So does a key that comes back in base64, hex, URL, or JSON form. |
| `windows_round_trip` | Windows locks a test value and opens it with the matching key. |
| `software_is_not_passport` | A key kept by ordinary Windows software does not pass as a Windows Hello key. |
| `every_policy_is_required` | A Windows Hello key with a missing or changed rule is not used. |
| `silent_unlock_disqualifies_provider` | A key that opens without asking you is not used. |
| `a_canceled_or_cached_open_releases_nothing` | A prompt you cancel, or one that Windows skips, opens nothing. |

## Where trust starts and ends, by design

- The agent gets a stand-in, which works only in this run and dies with it. Only the helper on this PC and the site you allowed get the real key. The exception is a key that `hushkey list` marks with "programs get the real value".
- "Once" allows the program, and what it starts, to use the key until the run ends. With `--every-time` it is one request. At that site they can do what the key allows, which can include spending money.
- A yes is for one site. A key with three sites asks for each of them.
- "This project" remembers the program you started, by its place and signer, the project (the nearest folder with `.git`, or the folder you started in), the site, and this version of the key. Replace the key, and Hushkey asks again. `hushkey lock` closes the vault and forgets none of this.
- "This project" does not remember the rest of the command. After a yes for `python`, every script that is started with it in that project can use the key. The next run may also start other programs in between.
- If you replace or forget a key during a run, its open question and its WebSockets end. The run asks again for the new key, or gets nothing if its rule is another.
- Hushkey goes through the first proxy it finds in `HTTPS_PROXY`, `ALL_PROXY`, and `HTTP_PROXY`, written as `http://`, `https://`, or `socks5://`, also for a program that would ignore it, and leaves out the sites in `NO_PROXY`. The proxy sees the name of the site and encrypted bytes. If it fails, the request fails. Hushkey does not see a proxy that is set only in Windows, and cannot use one that wants a Windows sign-in.
- A company that installed its own root certificate on this PC can read what goes to a site, also the key. Hushkey trusts what an administrator installed for the whole PC, because nothing would work in such a network otherwise. It does not trust a certificate that only your account has, since your agent could add one.
- Within a run you allowed, `hushkey:NAME` works like the stand-in. Before you share a file, look for secrets that `scan` did not know.
- Only the headers of a request are swapped. A key in the address, such as `?key=`, in the body, or in a WebSocket message stays a stand-in, and the site refuses it.
- Programs in WSL or in a container are not part of a run and get nothing. Hushkey reads every connection that goes through its proxy to the site of a key, except the agent's own to the site it signs in to, and speaks HTTP/1.1 on it, so a program that needs HTTP/2 there does not work.
- A site can return a secret in a form that Hushkey does not look for. It knows the key as it is and in base64, hex, URL, and JSON form, in replies and in each WebSocket message. A key that a site cuts over two messages gets through. That cannot make an untrusted site safe.
- A key set to `--as-it-is` goes to the program as the real value, and the program can keep it. Hushkey asks every time. `export` puts a key on the clipboard, and `undo` puts keys back into files, where other programs and backups can copy them.
- Moving a key does not reach the copies made before. Replace it at the site it belongs to.
- Sign-ins of other tools stay as they are, such as `.npmrc`, `.aws\credentials`, SSH keys, and that of the agent itself. Any program of yours can read them.
- Approving takes a real keyboard, mouse, or screen. What most remote-control tools, the on-screen keyboard, or a program that remaps keys send counts as made up, and the button does not fill.
- The helper has the real key in its memory while it works, and the window has the key you type and the recovery code it shows. Windows keeps other programs of yours out of both. It does not keep out an administrator, or a program that is part of Windows itself.
- The helper never has administrator rights, also when an administrator starts it. Programs started from an administrator's terminal have them and can read every key.
- Every program you start has the same rights as you. One that takes control of a program inside a run counts as that program. One that changes `hushkey run` in memory as it starts can name another folder or program for that run. Windows gives an ordinary program no way to tell.
- A program that puts the whole old `vault.json` back also brings back the old keys and the old yeses.
- `hushkey.exe` is in your user folder, where every program that runs as you can write. One that replaces the file, or puts another `hushkey` earlier in your `PATH`, controls what you start next. Hushkey cannot tell that its own file was swapped. `Get-Command hushkey` shows which file starts. Check that one with `gh attestation verify (Get-Command hushkey).Path --repo LgcY-v2/hushkey`.
- With [Windows account protection alone](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), another program running as you can also open the vault. Set up Windows Hello, and `hushkey hello` moves the vault to it.

## Windows Hello, by design

The vault and each "ask every time" key use separate Windows keys.
An open vault serves every run until you sign out, restart the PC, update Hushkey, or run `hushkey lock`. Locking the screen or closing the lid does not close it. An "ask every time" key needs your PIN, face, or fingerprint for each request.
Windows does not tie these keys to Hushkey. Another program that runs as you can ask Windows for the same approval in its own words. If you give your PIN, face, or fingerprint there, it can open the vault, and the prompt does not name the program. Without them it gets nothing: on a test PC, silent requests and PINs entered by code were all refused, also while a real approval was open.
Such a program can also delete the Windows key without asking. Then only the recovery code opens the vault.
A recovery code is another way to open the vault. Keep it offline and away from the agent.
It does not bring back "ask every time" keys. They are lost after a [PIN reset that deletes Windows Hello keys](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/pin-reset) or a move to a new PC. `hushkey recover` lists them, each with the command that adds it again. You need the key itself for that: your own copy, or a new one from its site.

The automated tests use temporary keys of ordinary Windows software, so they cannot show that Windows asked a person.
On a test PC with a PIN, run `hushkey hello-check` and confirm the prompt. It passed if it says that Windows still required approval after reopening the key, and that the test key is gone, and ends with code 0.
