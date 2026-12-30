# Grrrds for Hermes

Checks your Hermes skills, plugins and connectors for warning signs, and asks or refuses before an unapproved skill or connector is used.
Everything runs on your computer.

- **Automatic scan.** New and changed items are checked each time you send a message. Hermes tells you once about each flagged one.
- **Before first use.** An unapproved skill or connector marked Stop is refused. Any other one you haven't approved brings up Hermes's approval prompt, even with no known problems. "Always allow" covers only that version of that item. See "What it asks about" for exactly when.
- **Risky actions.** Sending private keys out or wiping your home folder is refused. Other warnings go to Hermes's approval prompt, where "always allow" covers only that exact action.
- **Editor extensions.** If your AI tries to install a VS Code or Cursor extension that was removed from its store as malware or a fake, it's refused.
- **Setup check.** Looks up known vulnerabilities in your Hermes version, and finds risky settings.
- **Update score.** Rates Hermes and your computer green, orange or red by how out of date they are, and tells you once if something is red.
- **Dashboard.** One local page with what needs you and what was stopped.

## Start

    hermes plugins install mannystatus/hermes-grrrds --enable
    hermes grrrds scan          # what's installed
    hermes grrrds trust --all   # approve what you recognize; items marked Stop are left out
    hermes grrrds check         # this Hermes version, its settings and the update score
    hermes grrrds dashboard     # open the dashboard

In a chat, `/grrrds` shows the results. It can't approve anything: approving works only from your own terminal.

## What it asks about

| Your AI wants to | An item you haven't approved |
|---|---|
| Open a skill, also one that comes with a plugin | Asks, or refuses if it's marked Stop |
| Call a connector's tool (`mcp__...`) | Asks, or refuses if it's marked Stop |
| Run a terminal command or code that names the folder of one of your skills (not a plugin's) | Asks, or refuses if it's marked Stop |
| Call a tool that another plugin added to Hermes itself | **Not held for approval.** The plugin is scanned, and you're told if it's flagged. |

Hermes doesn't tell plugins which plugin a tool belongs to, so Grrrds can't match such a call to the plugin it scanned. A plugin's hooks run as soon as Hermes loads it.
So check a new plugin with `hermes grrrds scan` before you turn it on. The risky action checks do look at every tool call.

## What it touches

- **Network:** none. No telemetry, no accounts, no self-updating. The vulnerability, release and removed-extension lists are dated files inside the plugin.
- **Reads:** your `skills` and `plugins` folders and `config.yaml`. For your profile's `.env`, it checks only who may open it.
- **Never opens:** files whose names say they hold keys or sign-ins, wherever they are: `.env` files (also `prod.env` and `.envrc`), private keys, `auth.json`, `.netrc`, `.npmrc`, `.pypirc`, files named for credentials, tokens, secrets, OAuth or service accounts, Docker, Kubernetes and GitHub sign-ins, and browsers' saved passwords. The full list is `_KEY_FILE` in `engine/rules.py`. An item that holds one is marked Check, and the report says the file wasn't opened. It can't tell when such a file changes.
- **It goes by names.** Samples such as `.env.example` are read. A key saved in a file with an ordinary name, such as `notes.txt` or `config.json`, is read like the rest of that skill. `python tests/test_key_files.py` in this folder shows what's opened and what isn't.
- **Also reads:** your system's version and update records, such as `/var/log/apt` on Ubuntu or `InstallHistory.plist` on a Mac, to see when it was last updated.
- **Writes:** its own data folder, plus an export file only where you ask for one.
- **Shell commands and background processes:** none. `dashboard` opens the page in your browser unless you add `--no-open`.
- **Added to your chat:** short notices about flagged items, so your AI provider sees them.
- **Approvals:** it adds questions and refusals. It never approves anything or weakens a Hermes check.

## Limits

- It doesn't hold calls to other plugins' own tools. See "What it asks about".
- "No known problems" isn't a promise of safety. It can miss things and it can flag safe ones.
- If you run Hermes with approvals turned off, items marked Check and new ones may go through.
- Scheduled jobs have nobody to ask, so Hermes normally refuses unapproved items there. Approve what they use first.
- If the plugin fails to load, Hermes runs without it. Check `hermes plugins list` after updates.
- Other plugins have the same access as Hermes, so a malicious one could switch this one off.

## License

Apache License 2.0. See `LICENSE`, and `NOTICE` for the fonts and lists by others. The Grrrds name and logo aren't included.
