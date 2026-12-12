# Installing scanmyapi

Each release publishes six CLI archives (macOS, Linux and Windows, AMD64 and
ARM64), a `SHA256SUMS` file, `runner.json` and `install.sh`. The MCP setup helper
(`scanmyapi mcp`) is part of the same binary; there is nothing else to install.

## In one line (macOS, Linux)

```bash
curl -fsSL https://github.com/scanmyapi/cli/releases/latest/download/install.sh | sh
```

The script downloads the archive for this machine and `SHA256SUMS` from the same
release, refuses to install on a checksum mismatch, and puts `scanmyapi` in
`~/.local/bin`. It never uses sudo. `BINDIR=/somewhere` installs elsewhere and
`SCANMYAPI_VERSION=v0.4.0` pins a release. It needs `curl` or `wget`, `tar` and
`sha256sum` or `shasum`. The checksum catches a corrupted or swapped download, not a
compromised release; to read the script first, download it and run `sh install.sh`.

## By hand

The steps the script takes, and the only route on Windows:

1. Download the archive for your platform and `SHA256SUMS` from the release.
2. Verify the archive before extracting it:

   ```bash
   sha256sum --check --ignore-missing SHA256SUMS
   ```

   (`shasum -a 256 --check --ignore-missing SHA256SUMS` on macOS.)
3. Extract `scanmyapi` (`scanmyapi.exe` on Windows) and put it on your PATH.
4. Confirm it runs: `scanmyapi version`.

Each archive also carries the CLI's own `LICENSE` (Apache 2.0) and `NOTICE`, and
`THIRD_PARTY_NOTICES.txt`, the licences of the libraries compiled into the binary.

## Update the CLI

```sh
scanmyapi update --check
scanmyapi update
```

On macOS and Linux, `update` replaces the installed release binary after verifying
its archive against the new release's `SHA256SUMS`. The binary's directory must
be writable. The next scan can pull the runner image pinned by the new binary.
Use `scanmyapi doctor --pull` to pull it ahead of time.

On Windows, check the version with `scanmyapi update --check`, then download and
verify the new ZIP as shown above. On older releases without the command, rerun
the one-line installer on macOS or Linux. Set `BINDIR` if you installed to a custom
directory. Use your package manager to upgrade a package-managed install.

## The runner image

Every scan runs in a locked-down container started from the runner image. A
release binary has the image's exact digest compiled in, so the CLI always runs
the runner it was released with, never a moving tag. The same reference is in the
release's `runner.json`.

- **In a terminal**, the first scan offers to pull the image and asks before it
  does.
- **In CI** there is no one to ask, so pull the image before the run. The binary
  knows its own digest, so this needs no download:

  ```bash
  scanmyapi doctor --pull
  ```

  The same reference is `image` in `runner.json`, if you pull with Docker
  yourself: `docker pull "$(jq -r .image runner.json)"`.

`--image` and `SCANMYAPI_RUNNER_IMAGE` choose a different runner image
explicitly. The image contains the scanner and the tools it drives (sqlmap,
testssl, commix, dalfox, interactsh-client), with their licences.

## The Kali image (`--kali`, `--level deep`)

`--kali` starts a second container beside the runner with nuclei, ffuf, nikto,
whatweb, katana and arjun. A release binary has this image's digest compiled in
too (`kali_image` in `runner.json`), and the CLI pulls it the same way: it asks
first in a terminal, and in CI you pull it before the run. Inside a project whose
`level:` or `passes:` turns Kali on, `scanmyapi doctor --pull` pulls it with the
runner; otherwise add `--kali`:

```bash
scanmyapi doctor --pull --kali
```

`SCANMYAPI_KALI_IMAGE` chooses a different image. The ZAP image
(`ghcr.io/zaproxy/zaproxy:stable`) comes from the ZAP project and is pulled on
first use; `SCANMYAPI_ZAP_IMAGE` overrides it.

Next: [setup.md](setup.md) takes a repository to a validated `scanmyapi.yml`.
