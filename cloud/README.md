# Cloud build, sign and install (this fork only)

This fork adds a workflow that builds NeoFreeBird with two extra fixes, puts it
into the owner's X IPA, signs it with the owner's cloud Apple Development
certificate and publishes it to a private install page. Nothing here changes
how upstream NeoFreeBird builds.

| Path | What it is |
|------|-----------|
| `src/Reborn/RebornShareMediaOnly.m` | Shares from X show only the post's picture or video in Messages (no name/likes caption or X link card) |
| `ios_photo_share_link_back_enabled` in `src/Hooks/FeatureSwitches/FeatureSwitchRules.m` | Turned off, so sharing a photo sends only the photo. X otherwise adds "From <post link>" in Messages and Mail, which previews as a second picture |
| `src/Reborn/RebornHoldVideoDownload.m` | Press and hold a video (full screen or in the timeline) to get NeoFreeBird's download options, like holding a photo |
| `.github/workflows/sign-x.yml` | Build NeoFreeBird, swap it into the X IPA, sign, publish |
| `.github/cloud-requests/sign-x.json` | The request: sealed IPA link, install slot, title, note, worker |
| `cloud/scripts/swap_neofreebird.py` | Replaces the NeoFreeBird files inside an X IPA that already has NeoFreeBird |
| `cloud/scripts/asc_signing.py` | Gets the certificate and profile from the Apollo Cloud vault (renews them through App Store Connect) |
| `cloud/linux/setup-toolchain.sh` | Sets up clang, lld and the iOS SDK tools on Ubuntu, so the build needs no Mac |
| `cloud/linux/setup-tests.sh` + `cloud/linux/tests/` | Lets `test.sh` run on Ubuntu with GNUstep, so the v7 tests need no Mac |
| `cloud/scripts/sign_ipa_linux.py` | Signs the app, its extensions and every dylib with `rcodesign`, then checks every signature |
| `cloud/scripts/resign-ipa-codesign.sh` | The same signing with Apple's `codesign`, for use on a Mac |
| `cloud/scripts/ota_publish.py` + `cloud/ota/worker.js` | Deploys the `neofreebird-ota` install worker and uploads the build, then downloads it back and checks every byte |
| `cloud/scripts/sealed_link.py`, `fetch_ipa.py` | Open the sealed IPA link and download the IPA (Google Drive links work) |

The signing and publishing scripts are copied from
Thetromboneman1/Apollo-Reborn (`scripts/cloud/`), where they were written.

## One-time setup

1. Actions tab: enable workflows for this fork (GitHub turns them off on new forks).
2. Settings > Secrets and variables > Actions > New repository secret:
   `OP_CLOUD_SIGNING_TOKEN`, the same "Apollo Cloud GitHub" 1Password service
   account token the Apollo fork uses.
3. Settings > Actions > General > Fork pull request workflows: require approval
   for all outside collaborators.

## Building

Push a change to `.github/cloud-requests/sign-x.json` on any branch but `main`
(change `requested_at` to rebuild), or use Actions > Build, sign and publish X >
Run workflow. The run's summary has the install page,
`https://neofreebird-ota.<workers subdomain>.workers.dev/install`, behind the
owner's Cloudflare sign-in.

Delete the installed X before tapping Install. With a copy already installed, iOS
shows the prompt, starts the download and drops it after a few MB without an
error. That happened with Mac-signed and Linux-signed builds, and with a higher
build number. The cause isn't known; the phone's own log would show it.

The IPA link is sealed so it never appears in this public repo or its logs:

```sh
echo '<link>' | python3 cloud/scripts/sealed_link.py seal --pubkey <Sign IPA public key>
```

Put the output in `url_sealed`. The IPA must be X with NeoFreeBird already
injected (its load commands and CydiaSubstrate.framework are reused); the
workflow replaces only NeoFreeBird's files.

## YouTube (YTKACE)

`.github/workflows/sign-ytkace.yml` signs a release IPA from itzzace/ytkace and
publishes it to its own page, `https://ytkace-ota.<workers subdomain>.workers.dev/install`.
To move to a new release, change `tag`, `asset` and `sha256` in
`.github/cloud-requests/sign-ytkace.json` on any branch but `main`.
`cloud/scripts/thin_ipa.py` first drops the arm64e slice of YouTube's one fat
library, because `sign_ipa_linux.py` accepts thin arm64 files only.

## TikTok (RXTikTok)

`.github/workflows/sign-tiktok.yml` signs a TikTok IPA that already has RXTikTok
in it and publishes it to `https://tiktok-ota.<workers subdomain>.workers.dev/install`.
For a new version, seal its link as above and change `url_sealed`, `sha256` and
`note` in `.github/cloud-requests/sign-tiktok.json` on any branch but `main`.
It never touches the older `rxtiktok-ota` page.

## Safety

- The workflow runs only on push or a manual run, which need write access to
  this repo, and only in the owner's fork. Pull requests from other forks get no
  secrets.
- Nothing signed is uploaded as an artifact or release. The signed IPA goes only
  to the install page; its download links are signed and expire after 2 hours.
- Upstream's own workflows (`build.yml` and `release.yml`) are unchanged. Don't
  run them with "Upload IPA as artifact (Public)" for a build containing X.

Tests: `python3 cloud/tests/swap_neofreebird_test.py`,
`python3 cloud/tests/sign_ipa_linux_test.py` and
`python3 cloud/tests/lint_strings_test.py`.
