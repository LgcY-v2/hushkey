# Security

## Report a problem privately

Open [Report a vulnerability](https://github.com/LgcY-v2/hushkey/security/advisories/new).
If the form is unavailable, open an issue asking only for a private contact.
Keep details out of public issues, discussions, and pull requests.

Include your Windows build, Hushkey version, the command with fake values, what you expected, and what happened.
Leave out real keys, recovery codes, vault files, settings, and unedited logs.
If a key may have escaped, revoke it at the provider, check recent use, and issue a new one.

## What a stand-in protects

Run `cargo test` on Windows. The following checks use fake keys.

| Check | What it covers |
| --- | --- |
| `stand_in_has_shape_but_no_secret` | A fresh stand-in differs from the original key. |
| `swaps_only_for_its_host_and_place` | The Helper swaps a bearer token in the allowed header at the allowed host. |
| `basic_password_is_swapped_and_both_forms_are_hidden` | The Helper also tracks the encoded Basic credential for replacement. |
| `hides_the_key_at_every_split` | A literal key split across reply chunks becomes a stand-in. |
| `hides_the_key_in_common_encodings` | So does a key that comes back in base64, hex, URL, or JSON form. |
| `windows_round_trip` | Windows can wrap a test value and open it with the matching RSA key. |
| `software_is_not_passport` | The Microsoft software key provider fails the Passport identity check. |
| `every_policy_is_required` | A missing or changed key policy stops the check. |
| `silent_unlock_disqualifies_provider` | A Windows key that opens silently fails the presence check. |
| `a_canceled_or_cached_open_releases_nothing` | Simulated cancellation or a failed presence check withholds the result. |

## Where trust starts and ends, by design

- For supported requests, the agent receives a stand-in, a placeholder for one run. The local Helper and the approved site receive the real key.
- "Once" allows the program and its children to make requests until the run ends. They can access data, take actions, and incur charges at that site.
- "This project" remembers the program you started, project folder, key, and site. A child shown for one request can change on the next run.
- A key name can work like a stand-in within an authorized run. Check the rest of a file for unrecognized secrets before sharing it.
- A site can return a secret in a form that Hushkey does not look for. It knows the key as it is and in base64, hex, URL, and JSON form. That cannot make an untrusted site safe.
- Handover gives the program the real value for it to keep. This always requires a new decision. Export puts it on the clipboard. Undo may restore it to a file. Other programs, history, and backups may retain copies.
- Moving an old key cannot recall copies. Rotate it at the provider.
- The Helper uses plaintext in memory. The window handles keys you enter and can show a recovery code. An administrator or a program that can read or control the Helper, approval window, or Windows session is outside this protection.
- `hushkey.exe` is in your user folder, where every program that runs as you can write. One that replaces the file, or puts another `hushkey` earlier in your `PATH`, controls what you start next. Hushkey cannot tell that its own file was swapped. Check a file you doubt with `gh attestation verify hushkey.exe --repo LgcY-v2/hushkey`.
- With [Windows account protection alone](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), another program running as you can also open the vault.

## Windows Hello, by design

The vault and each "ask every time" key use separate Windows keys.
An open vault can serve more than one run. A separate key needs a fresh Windows approval for each unlock.
Windows does not tie these keys to Hushkey. Another program that runs as you can ask Windows for the same approval in its own words. If you enter your PIN there, it can open the vault, and the prompt does not name the program. Without your PIN it gets nothing: on a test PC, silent requests, 1,213 tries during two real approvals, and PINs entered by code were all refused.
Such a program can also delete the Windows key without asking. Then only the recovery code opens the vault.
A recovery code is another way to open the vault. Keep it offline and away from the agent.
It cannot replace a missing per-use Windows key. After a [destructive PIN reset](https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/pin-reset) or a move to a new PC, you may need to replace those keys at the provider.

The automated tests use temporary software keys. They cannot establish that Windows asked a person.
On a test PC with a PIN, run `hushkey hello-check`. Expect a real prompt and a final line confirming removal.
Treat a missing prompt, a failed step, or a missing cleanup confirmation as a failed check.
