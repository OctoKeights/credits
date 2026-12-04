# The release key ceremony

This is the step-by-step script and checklist for making the release authority's keys. It
assumes you have never held a key ceremony before. The rule it carries out is in
[UPGRADES.md](UPGRADES.md) §11, *Making the Phase 1 keys*: a 3-of-5 policy of hybrid keys, made
on a computer that is never online. The full list of what the ceremony must produce, and where
each value is pinned, is in [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1, *Turning
it on*.

Every command here exists in `xcr-cli` or in this repository's `scripts/`.
`scripts/test-install-scripts.sh` runs the same commands, with 2 of 3 test keys, on every CI
run.

---

## 1. What you will end up with

- **Five signer keys.** Each is a release wallet holding a `HybridSchnorr25519MlDsa65` key
  (Curve25519 Schnorr plus ML-DSA-65). Each is encrypted with its keyholder's passphrase and
  stored on its own USB stick, `KEY-1` to `KEY-5`. Each keyholder keeps their stick in a
  different place. No person or place ever holds three keys.
- **One classical key.** A sixth release wallet, on stick `KEY-C`, held by the release
  coordinator. Its Curve25519 Schnorr key makes the classical signature on every release. It is
  not a member of the policy, so it can't sign a release on its own.
- **The release policy.** Any 3 of the 5 signer keys. Its key is 66 hex characters starting
  `05`, and it is pinned in `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`.
- **Succession shares.** For each of the six wallets, three Shamir shares, any two of which
  rebuild that wallet (`split-backup --threshold 2 --shares 3`). Each set is held by three people
  that keyholder trusts. Each share holder holds shares of one keyholder only.
- **The public record.** The public keys, the policy and their fingerprints, on stick `PUBLIC`.
  Nothing secret is ever copied to it.

## 2. Roles

- **Keyholders 1 to 5.** Each brings a passphrase they can remember, and the names of three
  share holders.
- **Release coordinator** (Sam). Holds `KEY-C` and runs the commands in *After the ceremony*.
  The coordinator may also be one of the keyholders.
- **Reader and checker.** Two people, keyholders or not, who read the fingerprints aloud and
  check them.

## 3. What to bring

- A spare computer (x86-64, with a USB port). Disconnect its network cable before you start.
  If it has Wi-Fi, take the card out if you can, or switch it off in the firmware settings.
  Nothing on its disk is used.
- **USB sticks, new, labelled with a permanent marker:**
  - `LIVE`: the Linux system to boot;
  - `TOOLS`: `xcr-cli`;
  - `KEY-1` to `KEY-5` and `KEY-C`: the wallets, one per stick;
  - `PUBLIC`: the public record.

  Buy them FAT32-formatted and don't reformat them.
- **Paper:** 18 share cards (three per wallet), a pen per person, tamper-evident envelopes, and
  a printed copy of this document.

## 4. Before the day, on a normal computer

### 4.1 The Linux system: Debian 13 live

1. Download `debian-live-13.*-amd64-standard.iso`, `SHA512SUMS` and `SHA512SUMS.sign` from
   `https://cdimage.debian.org/debian-cd/current-live/amd64/iso-hybrid/`.
2. Check the download. On Windows, run these in Git Bash.
   ```bash
   gpg --keyserver keyring.debian.org --recv-keys DF9B9C49EAA9298432589D76DA87E80D6294BE9B
   gpg --verify SHA512SUMS.sign SHA512SUMS
   sha512sum -c SHA512SUMS --ignore-missing
   ```
   - `gpg` must say *Good signature from "Debian CD signing key"*. Compare the fingerprint with
     the one on `https://www.debian.org/CD/verify`.
   - `sha512sum` must print `OK` for the `.iso`.
   - If either check fails, stop.
3. Write the `.iso` to the `LIVE` stick. On Linux, use
   `sudo dd if=debian-live-13.*-amd64-standard.iso of=/dev/sdX bs=4M conv=fsync`, with `sdX`
   taken from `lsblk`. On Windows, use Rufus in "DD image" mode.

### 4.2 The `xcr-cli` the ceremony uses

1. If no `xcr-core` testnet release has been made since `cadd131`, make one. Push a tag
   `vX.Y.Z-testnet` from `main`, and wait for `.github/workflows/release.yml` to publish it. Its
   `xcr-release-verify` files are the verifier you pin afterwards.
2. Download its Linux archive and check it:
   ```bash
   TAG=vX.Y.Z-testnet
   gh release download "$TAG" --repo xcr-org/xcr-core \
     --pattern "credits-$TAG-linux-x86_64.tar.gz" --pattern "credits-$TAG-linux-x86_64.tar.gz.sha256"
   sha256sum -c "credits-$TAG-linux-x86_64.tar.gz.sha256"
   gh attestation verify "credits-$TAG-linux-x86_64.tar.gz" --repo xcr-org/xcr-core \
     --signer-workflow xcr-org/xcr-core/.github/workflows/release.yml --source-ref "refs/tags/$TAG"
   tar -xzf "credits-$TAG-linux-x86_64.tar.gz"
   sha256sum "credits-$TAG-linux-x86_64/xcr-cli"
   ```
   - `sha256sum -c` must print `OK`.
   - `gh attestation verify` must succeed.
   - Write the last SHA-256 on the printed copy of this document, as "xcr-cli SHA-256".
3. Copy `credits-$TAG-linux-x86_64/xcr-cli` to the `TOOLS` stick. Nothing else goes on it.

## 5. The ceremony

Tick each box on the printed copy as you go. One person types; everyone else watches the
screen, except while a keyholder types their passphrase.

### 5.1 Start the offline computer

- [ ] Network cable unplugged, Wi-Fi out or switched off.
- [ ] Only the `LIVE` stick plugged in. Boot from it (the firmware's boot menu key is usually
      F12, F11 or Esc) and pick *Debian GNU/Linux Live*.
- [ ] At the prompt (user `user`, password `live` if asked), check that the network is off:
      ```bash
      sudo rfkill block all
      ip -br link
      ```
      Only `lo` may be `UP`. If any other interface is `UP`, run `sudo ip link set <name> down`
      and unplug it.
- [ ] Work in memory only:
      ```bash
      mkdir -p /tmp/ceremony && cd /tmp/ceremony
      sudo mkdir -p /mnt/tools /mnt/key /mnt/public
      ```

### 5.2 Bring in `xcr-cli`

- [ ] Plug in `TOOLS`. Run `lsblk`, and find the new stick's partition, for example `sdb1`.
      ```bash
      sudo mount -o ro /dev/sdb1 /mnt/tools
      cp /mnt/tools/xcr-cli /tmp/ceremony/ && chmod +x /tmp/ceremony/xcr-cli
      sha256sum /tmp/ceremony/xcr-cli
      sudo umount /mnt/tools
      ```
- [ ] Read the SHA-256 aloud and compare it with "xcr-cli SHA-256" on paper. If it differs,
      stop.
- [ ] Unplug `TOOLS`.

### 5.3 Make each wallet

Do this six times: for keyholders 1 to 5 with `KEY-1` to `KEY-5`, then for the coordinator with
`KEY-C` (use `N=C`). Only one key stick is plugged in at a time.

- [ ] Plug in `KEY-N`, find its partition with `lsblk`, and mount it:
      ```bash
      N=1    # 1 to 5, then C
      sudo mount -o uid=$(id -u),gid=$(id -g) /dev/sdb1 /mnt/key
      ./xcr-cli release-keygen --wallet /mnt/key/release-$N.wallet | tee public-$N.txt
      ```
      It prints `Release Signing PubKey : <64 hex>` and `Quantum-Safe Key : <66 hex starting
      04>`.
- [ ] **The keyholder alone** sets the wallet's passphrase. Everyone else looks away.
      ```bash
      ./xcr-cli encrypt-wallet --wallet /mnt/key/release-$N.wallet
      ```
- [ ] The keyholder checks the passphrase: the keys printed must be the ones in
      `public-$N.txt`.
      ```bash
      ./xcr-cli release-keygen --wallet /mnt/key/release-$N.wallet
      cat public-$N.txt
      ```
- [ ] **Succession shares.** The keyholder types the passphrase once more.
      ```bash
      ./xcr-cli split-backup --wallet /mnt/key/release-$N.wallet --threshold 2 --shares 3 > shares-$N.txt
      grep 'Share URI' shares-$N.txt
      ```
      - Copy each `Share URI` (`xcrshare1_2of3_<i>_…`) onto its own card, in groups of eight
        characters, with "Share i of 3, wallet N" and the share holder's name. A second
        person reads the card back against the screen.
      - Only the URI rebuilds a wallet (`combine-backup` reads URIs), so the 24 words on screen
        are not needed.
- [ ] **Test the shares.** Rebuild the wallet from two cards, typed back in from the paper. The
      keys printed must match `public-$N.txt`. Then destroy the copies in memory.
      ```bash
      ./xcr-cli combine-backup --wallet /tmp/ceremony/check.wallet --shares-list "<card 1 URI>,<card 3 URI>"
      ./xcr-cli release-keygen --wallet /tmp/ceremony/check.wallet
      shred -u /tmp/ceremony/check.wallet shares-$N.txt
      ```
- [ ] Unmount and hand over:
      ```bash
      sync && sudo umount /mnt/key
      ```
      - Unplug `KEY-N` and put it in an envelope labelled with the keyholder's name and the
        first 8 characters of their `Quantum-Safe Key`.
      - Seal the envelope; the keyholder signs across the seal and keeps it.
      - Seal the three share cards in three envelopes for the three share holders.

### 5.4 Make the policy

- [ ] With all five `public-1.txt` … `public-5.txt` made:
      ```bash
      m() { sed -n 's/^Quantum-Safe Key *: //p' public-$1.txt; }
      C=$(sed -n 's/^Release Signing PubKey *: //p' public-C.txt)
      ./xcr-cli release-policy --threshold 3 --members "$(m 1),$(m 2),$(m 3),$(m 4),$(m 5)" --pubkey "$C" | tee policy.txt
      ```
      It prints the policy text (`xcrmsig1_…`), the classical release key, and the release
      authority key to pin, which starts `05`. Keep the members in the order 1 to 5.

### 5.5 The public stick

- [ ] Plug in `PUBLIC` and copy only the public files:
      ```bash
      sudo mount -o uid=$(id -u),gid=$(id -g) /dev/sdb1 /mnt/public
      cp public-1.txt public-2.txt public-3.txt public-4.txt public-5.txt public-C.txt policy.txt /mnt/public/
      (cd /mnt/public && sha256sum public-*.txt policy.txt > SHA256SUMS && ls -la && cat SHA256SUMS)
      grep -rl 'xcrshare1_\|XCRENC' /mnt/public; echo "secrets found: $? (1 means none)"
      ```
- [ ] The listing shows exactly eight files: `public-1.txt` to `public-5.txt`, `public-C.txt`,
      `policy.txt` and `SHA256SUMS`. The check must report `1` (nothing secret found).

### 5.6 Read the fingerprints aloud, twice

- [ ] Show `policy.txt`. The reader reads the release authority key (`05…`, 66 characters)
      aloud in groups of four. The checker writes it on the printed copy, then reads it back.
- [ ] Do the same for the classical release key (64 characters).
- [ ] **Swap roles and do both again.** Both written copies must match the screen and each
      other.
- [ ] Write the first 16 characters of the `SHA256SUMS` line for `policy.txt` on the paper too.
- [ ] Unmount: `sync && sudo umount /mnt/public`. Unplug `PUBLIC`.

### 5.7 Wipe

- [ ] Run `sudo poweroff`. The live system keeps everything in memory, so switching off
      erases the wallets' copies, the shares file and the shell history.
- [ ] Unplug the power for a minute. Take out the `LIVE` stick.
- [ ] Count the sticks: `KEY-1` to `KEY-5` and `KEY-C` in sealed envelopes with their holders,
      and `PUBLIC` with the coordinator.

## 6. After the ceremony: on the coordinator's computer

Do this in a checkout of `xcr-core`, with `xcr-desktop` checked out beside it. On Windows, use
Git Bash. Plug in `PUBLIC`; it is called `/e` below, so use its real drive letter.

1. Check the public record against the paper.
   ```bash
   cd /e && sha256sum -c SHA256SUMS && cat policy.txt && cd -
   ```
   Read the `05…` key and the classical key aloud against both written copies once more.
2. Pin the keys everywhere.
   ```bash
   cd ~/src/xcr-core && git switch main && git pull
   C=$(sed -n 's/^Classical release key *: //p' /e/policy.txt)
   A=$(sed -n 's/^Release authority key (pin this) *: //p' /e/policy.txt)
   scripts/pin-release-authority.sh keys "$C" "$A" --desktop ../xcr-desktop
   ```
3. Pin the verifier from the testnet release of §4.2:
   ```bash
   scripts/pin-release-authority.sh verifier vX.Y.Z-testnet --desktop ../xcr-desktop
   ```
4. Test, then commit and push `xcr-core`:
   ```bash
   cargo test -p xcr-release
   cargo test -p xcr-release --lib -- --ignored --exact release_authority::tests::official_release_authority_is_pinned
   git diff
   git commit -m "release: pin the release authority from the key ceremony" -- \
     crates/xcr-release/src/release_authority.rs scripts/install.sh scripts/install.ps1 scripts/redeploy-testnet-node.sh
   git push origin HEAD:main
   ```
5. Tag `xcr-core` for the apps, and make its first signed release. Follow
   [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1, *Release tagging and push order*,
   for the version bump, then:
   ```bash
   git tag core-X.Y.Z && git push origin core-X.Y.Z
   git tag vX.Y.Z-testnet && git push origin vX.Y.Z-testnet
   ```
   - Create the `release-channels` branch once (§1, *Turning it on*).
   - When `release.yml` has published the release, run:
     ```bash
     scripts/publish-node-release.sh vX.Y.Z-testnet --policy "$(sed -n 's/^Release policy (share with every member): //p' /e/policy.txt)" --wallet <KEY-C stick>/release-C.wallet
     ```
6. In `xcr-desktop`, set both `xcr-core` tags in `crates/xcr-desktop/Cargo.toml` to `core-X.Y.Z`,
   then:
   ```bash
   cargo fetch
   cargo test -p xcr-desktop --lib updater:: -- --include-ignored
   git commit -m "release: pin the release authority from the key ceremony" -- \
     Cargo.toml Cargo.lock crates/xcr-desktop/Cargo.toml scripts/install-desktop.sh scripts/install-desktop.ps1
   git push origin HEAD:main
   ```
   Then publish a desktop release:
   - `scripts\publish-desktop-release.ps1 -BumpBuild`, then commit, and push the tag
     `desktop-X.Y.N`;
   - `scripts\publish-desktop-release.ps1 -ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_…> -ClassicalWallet <KEY-C>\release-C.wallet`;
   - once the keyholders have signed, `-Signed desktop-update-desktop-X.Y.N.manifest`.
   The `desktop-binaries` branch keeps serving installed apps; don't delete it.
7. Send every keyholder the `xcrmsig1_` policy text from `policy.txt`, which is public.
8. Put `KEY-C` back where it is kept. It is plugged in only to sign a release.

## 7. Signing a release, for each keyholder

Each release needs three keyholders. Each one signs on their own offline machine (the same
Debian live stick, network off).

1. **Sign only after `scripts/publish-node-release.sh` reports that at least 3 independent
   builders reproduced the same bytes** for this release, and the hashes it shows match the
   ones the coordinator sent. The script stops by itself when they don't
   ([REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md) §6); never sign a manifest it didn't get to.
2. Copy the manifest file the coordinator sent onto the offline machine, and run:
   ```bash
   ./xcr-cli release-cosign --wallet /mnt/key/release-N.wallet --policy <xcrmsig1_…> \
     --pubkey <classical release key> --manifest <manifest file>
   ```
3. Read what it prints: the release, every file and every SHA-256. If anything is not what
   you expected, don't send the reply.
4. Send the coordinator the line `Member signature (send to the combiner): xcrshare1_…`. It is
   not secret. The coordinator combines three replies with `xcr-cli release-combine`.

## 8. If a key is lost

- A keyholder who loses their stick or passphrase, or who can no longer act, is replaced by a
  new policy. It needs 3 signatures of the current policy: `xcr-cli release-policy --replaces
  <classical>:<policy key> ...`, then `release-cosign` and `release-combine`
  ([UPGRADES.md](UPGRADES.md) §11, item 3).
- Two of that keyholder's share holders rebuild the wallet with `combine-backup` only to
  co-sign that replacement, on an offline machine, and then destroy the rebuilt copy.
- A suspected theft is handled the same way, at once.
