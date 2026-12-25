# ferret-cli

Check what a [Ferret](https://github.com/ferret-project/ferret) signed — a thing's export or a backup — and export
things from your Ferret.

Ferret signs three kinds of files with Ed25519 keys, as OpenSSH signatures:

- **A thing's signed PDF** (Print or export → Download signed PDF): drawn by the server and signed by your
  **household's** key, the signature appended after the PDF's end (PDF readers skip it).
- **A thing's export** (Print or export → Download signed ZIP): its Markdown, PDF, `item.json`, photos and documents,
  with `SHA256SUMS` signed by your **household's** key.
- **Backups**: each snapshot's manifest (the database copy's and every file's SHA-256) signed by the **server's** key.

`ferret verify` checks the signature, every file against it, and that the key is one **you** said to trust — so the
check doesn't rest on the key that came with the files.

## Install

Download `ferret` for your system from the [latest release](https://github.com/ferret-project/ferret-cli/releases/latest)
— one file, nothing else needed:

```bash
# Linux (x64; use ferret-linux-arm64 on a Raspberry Pi or other ARM machine)
curl -fsSL https://github.com/ferret-project/ferret-cli/releases/latest/download/ferret-linux-x64.tar.gz | tar xz
sudo mv ferret /usr/local/bin/

# macOS (Apple silicon; ferret-macos-x64 for Intel)
curl -fsSL https://github.com/ferret-project/ferret-cli/releases/latest/download/ferret-macos-arm64.tar.gz | tar xz
sudo mv ferret /usr/local/bin/
```

On Windows, unzip `ferret-windows-x64.zip` and put `ferret.exe` on your PATH.

Each release has `SHA256SUMS`, and GitHub's record that it built the files from this repository:
`gh attestation verify ferret-linux-x64.tar.gz --repo ferret-project/ferret-cli`.

### From source

Needs Node.js 22.6 or newer:

```bash
git clone https://github.com/ferret-project/ferret-cli.git
cd ferret-cli
npm ci && npm run build
npm link            # puts `ferret` on your PATH
```

## Trust your keys once

Get the fingerprints from Ferret, by a way you trust (your own screen):

- exports: **Settings → Household → Signing key**
- backups: **Settings → Server → Keys → Backup signing key**

```bash
ferret trust add exports SHA256:… --name Home
ferret trust add backups SHA256:… --name NAS
ferret trust list
```

Or, with your Ferret's address and an API key set (below), `ferret trust pull` adds your household's export key —
compare it with Settings once.

## Verify

```bash
ferret verify "Cordless drill.pdf"          # a signed PDF
ferret verify "Cordless drill.zip"          # an export (or the folder it unzips to)
ferret verify /mnt/nas/ferret-backups       # the newest backup in a backup folder
ferret verify /mnt/nas/ferret-backups --all # every backup there
ferret verify /mnt/nas/ferret-backups --max-age 2d   # and fail if the newest is over two days old (36h, 2d, 1w)
ferret verify export.zip --fingerprint SHA256:…   # accept this key for one check
ferret verify export.zip --json             # for scripts
```

```
✔ Cordless drill (exported 2026-11-24T17:56:41.267Z): good — signed by Home
  key SHA256:HRln2JMmTBqAphk/xV1IsRxeHxMV4aUyIn+L5JF1kjw
```

| Exit code | Meaning |
| --- | --- |
| 0 | good: signed, nothing changed, by a key you trust |
| 1 | something changed, is missing or was added, or the signature doesn't hold |
| 2 | usage |
| 3 | nothing changed, but signed by a key you don't trust — or you haven't said which to trust yet |
| 4 | not signed |
| 5 | good, but the backup is older than `--max-age` |

### Every day, on the NAS

A backup that stopped weeks ago still checks out, so give `--max-age` when nobody's watching. With `--quiet` it prints
only what isn't good, so cron has something to send only when something's wrong:

```cron
0 7 * * * /usr/local/bin/ferret verify /mnt/nas/ferret-backups --max-age 2d --quiet
```

The age is the date in the backup's signed manifest, not the file's. Run `ferret trust add backups …` as the user cron
runs it as, or give the key with `--fingerprint`. The guide,
[How to check your backups are good](https://digitalempire.us/guides/verify-backups), has more.

Checking a backup needs no `FILES_KEY`: it checks the encrypted files as they are, not what's inside them.

A PDF printed from the browser (Print, then Save as PDF) isn't signed: `ferret verify` says so (exit 4). Download the
signed PDF instead.

`ferret fingerprint <file.pub | export.zip | signed .pdf | backup folder>` prints the fingerprint of the key a file
carries.

## Export from your Ferret

Make an API key in Ferret (**Settings → Claude & API → New key**; read-only is enough), then:

```bash
ferret config set url https://ferret.example.com
ferret config set api-key        # paste it; it isn't left in your shell history
ferret export "cordless drill" --out ~/exports --verify
ferret export "cordless drill" --pdf --verify      # the signed PDF instead of the ZIP
ferret export 7e7fa822-ce72-400b-8ad7-264d8670fcd0 --parts photos,documents,warranties
```

If more than one thing matches, it lists them with their ids. `--parts` takes any of photos, documents, notes, links,
warranties, maintenance, repairs, loans, stock, history (the details are always there).

## Settings

`~/.config/ferret/config.json` (or `$XDG_CONFIG_HOME/ferret/config.json`), readable by you only:

```json
{
  "url": "https://ferret.example.com",
  "apiKey": "ferret_…",
  "trust": {
    "exports": [{ "fingerprint": "SHA256:…", "name": "Home" }],
    "backups": [{ "fingerprint": "SHA256:…", "name": "NAS" }]
  }
}
```

`FERRET_URL`, `FERRET_API_KEY` and `FERRET_CONFIG` override it. A Ferret with a certificate from your own authority:
`NODE_EXTRA_CA_CERTS=/path/to/ca.pem ferret export …`.

## Without this tool

Everything here can be checked with `ssh-keygen` and `shasum` too — each export's `VERIFY.txt` says how, and so does
Ferret's help (Backups → Signed backups).

## License

MIT
