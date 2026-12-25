# Grrrds for Hermes

Checks your Hermes skills, plugins and connectors for warning signs, and asks or stops before a risky one is used.
Everything runs on your computer.

- **Automatic scan.** New and changed items are checked each time you send a message. Hermes tells you once about each flagged one.
- **Before first use.** An unapproved item marked Stop is refused. Anything else you haven't approved brings up Hermes's approval prompt, even with no known problems. "Always allow" covers only that version of that item.
- **Risky actions.** Sending private keys out or wiping your home folder is refused. Other warnings go to Hermes's approval prompt, where "always allow" covers only that exact action.
- **Editor extensions.** If your AI tries to install a VS Code or Cursor extension that was removed from its store as malware or a fake, it's refused.
- **Setup check.** Looks up known vulnerabilities in your Hermes version, and finds risky settings.
- **Update score.** Rates Hermes and your computer green, orange or red by how out of date they are, and tells you once if something is red.
- **Dashboard.** One local page with what needs you and what was stopped.

## Start

    hermes plugins install grrrds
    hermes plugins enable grrrds
    hermes grrrds scan          # what's installed
    hermes grrrds trust --all   # approve what you recognize; items marked Stop are left out
    hermes grrrds check         # this Hermes version, its settings and the update score
    hermes grrrds dashboard     # open the dashboard

In a chat, `/grrrds` shows the results. It can't approve anything: approving works only from your own terminal.

## What it touches

- **Network:** none. No telemetry, no accounts, no self-updating. The vulnerability, release and removed-extension lists are dated files inside the plugin.
- **Reads:** your `skills` and `plugins` folders and `config.yaml`. It checks who may open `.env`, but never opens it or any sign-in file.
- **Also reads:** your system's version and update records, such as `/var/log/apt` on Ubuntu or `InstallHistory.plist` on a Mac, to see when it was last updated.
- **Writes:** its own data folder, plus an export file only where you ask for one.
- **Shell commands and background processes:** none. `dashboard` opens the page in your browser unless you add `--no-open`.
- **Added to your chat:** short notices about flagged items, so your AI provider sees them.
- **Approvals:** it adds questions and refusals. It never approves anything or weakens a Hermes check.

## Limits

- "No known problems" isn't a promise of safety. It can miss things and it can flag safe ones.
- If you run Hermes with approvals turned off, items marked Check and new ones may go through.
- Scheduled jobs have nobody to ask, so Hermes normally refuses unapproved items there. Approve what they use first.
- If the plugin fails to load, Hermes runs without it. Check `hermes plugins list` after updates.
- Other plugins have the same access as Hermes, so a malicious one could switch this one off.

## License

Apache License 2.0. See `LICENSE`, and `NOTICE` for the fonts and lists by others. The Grrrds name and logo aren't included.
