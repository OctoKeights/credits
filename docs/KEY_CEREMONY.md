# The release key ceremony

This is the step-by-step script and checklist for making the release authority's keys. It
assumes you have never held a key ceremony before. The smallest list is the founder and one
key custodian. Both approve every updated version, and both approve every add, remove, and
update. The steps below are written for five key custodians; stop after the people you have.
The rule is in
[UPGRADES.md](UPGRADES.md) §11, *Making the keys*. The keys are made
on a computer that is never online. The full list of what the ceremony must produce, and where
each value is pinned, is in [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1, *Turning
it on*.

Every command here exists in `xcr-cli` or in this repository's `scripts/`.
`scripts/test-install-scripts.sh` runs the same commands, with 2 of 3 test keys, on every CI
run.

---

## 1. What you will end up with

- **Five authentication keys.** Each is a release wallet holding a `HybridSchnorr25519MlDsa65` key
  (Curve25519 Schnorr plus ML-DSA-65). Each is encrypted with its key custodian's passphrase and
  stored on its own USB stick, `KEY-1` to `KEY-5`. Each key custodian keeps their stick in a
  different place. No person or place ever holds three keys.
- **One pinned authentication key.** The launch key the founder already made, on stick `KEY-C`.
  It is `595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9`, already pinned in
  `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX`. The ceremony does not make another one. Its
  signature authenticates every updated version, and so do the key custodians' authentication keys.
  An updated version is accepted only when this signature and 3 of the 5 key custodian signatures
  are both present. This key cannot publish an updated version on its own.
- **The release key.** The people on the list make it from their authentication keys. The smallest
  list is the founder at spot 0 and one key custodian, and both of them approve. More than half
  approve an updated version once the list is longer. When the
  group grows or shrinks, the next release key uses more than half of the new size. It is 66
  hex characters starting `05`, and it is pinned in `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`.
- **Succession shares.** For each of the six wallets, three Shamir shares, any two of which
  rebuild that wallet (`split-backup --threshold 2 --shares 3`). Each set is held by three people
  that the key custodian trusts. Each share holder holds shares of one key custodian only.
- **The public record.** The public keys, the policy and their fingerprints, on stick `PUBLIC`.
  Nothing secret is ever copied to it.

## 2. Roles

- **Key custodians 1 to 5.** Each brings a passphrase they can remember, and the names of three
  share holders.
- **Founder.** Spot 0 on the list. The one person who started the project. Steers with the core maintainers and the trusted community representatives, and holds one authentication key. There are many core maintainers, and a core maintainer may also be a key custodian. Trusted community representatives represent the broader technical community. Brings the launch key already made, keeps it on `KEY-C`, and runs the commands in *After the ceremony*. There is no second founder. The founder still sits in spot 0. When the founder leaves, spot 0 stays empty. It is not filled. The roles are set out in [GOVERNANCE.md](GOVERNANCE.md) §2.
- **Reader and checker.** Two people, key custodians or not, who read the fingerprints aloud and
  check them.

## 3. What to bring

- A spare computer (x86-64, with a USB port). Disconnect its network cable before you start.
  If it has Wi-Fi, take the card out if you can, or switch it off in the firmware settings.
  Nothing on its disk is used.
- **USB sticks, new, labelled with a permanent marker:**
  - `LIVE`: the Linux system to boot;
  - `TOOLS`: `xcr-cli`;
  - `KEY-1` to `KEY-5` and `KEY-C`: one stick each. `KEY-1` to `KEY-5` start empty. `KEY-C`
    receives the launch key wallet the founder already made;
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

### 4.3 The public key a key custodian uses at home

The launch key stays the founder's. A key custodian makes their own authentication key the same way, and the founder gives them a different public key while they do it.

1. The founder runs this once, from the phrase that made the launch key, and sends the line it prints.
   ```
   xcr-keys enroll-key
   ```
   The line is `Public key :` followed by 66 hex characters starting `04`.
2. The key custodian turns the network off and runs:
   ```
   xcr-keys authentication-key --public-key <those 66 hex characters> --wallet <their wallet file>
   ```
   Pasting the launch key stops the command. It prints `Authentication key :` followed by 66 hex characters starting `04`. They send that line back. That line is their authentication key in the release key (`release-policy --members`).
3. They keep the wallet offline, the same way §5.3 keeps a key stick. A key custodian who is in the room for §5.3 uses `release-keygen` there instead.

## 5. The ceremony

Tick each box on the printed copy as you go. One person types; everyone else watches the
screen, except while a key custodian types their passphrase.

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

### 5.3 Make each key custodian's wallet

Do this five times, for key custodians 1 to 5 with `KEY-1` to `KEY-5`. Only one key stick is
plugged in at a time. The founder's authentication key is the launch key already made; it is copied
in §5.3.1 and is not generated here.

- [ ] Plug in `KEY-N`, find its partition with `lsblk`, and mount it:
      ```bash
      N=1    # 1 to 5
      sudo mount -o uid=$(id -u),gid=$(id -g) /dev/sdb1 /mnt/key
      ./xcr-cli release-keygen --wallet /mnt/key/release-$N.wallet | tee public-$N.txt
      ```
      It prints `Authentication key : <64 hex>` and `Key custodian authentication key : <66 hex
      starting 04>`.
- [ ] **The key custodian alone** sets the wallet's passphrase. Everyone else looks away.
      ```bash
      ./xcr-cli encrypt-wallet --wallet /mnt/key/release-$N.wallet
      ```
- [ ] The key custodian checks the passphrase: the keys printed must be the ones in
      `public-$N.txt`.
      ```bash
      ./xcr-cli release-keygen --wallet /mnt/key/release-$N.wallet
      cat public-$N.txt
      ```
- [ ] **Succession shares.** The key custodian types the passphrase once more.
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
      - Unplug `KEY-N` and put it in an envelope labelled with the key custodian's name and the
        first 8 characters of their key custodian authentication key.
      - Seal the envelope; the key custodian signs across the seal and keeps it.
      - Seal the three share cards in three envelopes for the three share holders.

### 5.3.1 The founder's authentication key is the launch key

- [ ] Plug in the stick that holds the launch key wallet, copy that file to `KEY-C` as
      `release-C.wallet`, and unplug the source stick. Do not run `release-keygen` to make a
      new key.
- [ ] On `KEY-C`, check the wallet and save what it prints:
      ```bash
      ./xcr-cli release-keygen --wallet /mnt/key/release-C.wallet | tee public-C.txt
      ```
      The line `Authentication key` must be
      `595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9`.
      If it is anything else, stop.
- [ ] Encrypt it, check the passphrase, make the three succession shares, test two of them, and
      seal the stick and the cards, using the same steps as §5.3 with `N=C`.

### 5.4 Make the policy

- [ ] With all five `public-1.txt` … `public-5.txt` made:
      ```bash
      m() { sed -n 's/^Key custodian authentication key *: //p' public-$1.txt; }
      C=$(sed -n 's/^Authentication key *: //p' public-C.txt)
      ./xcr-cli release-policy --threshold 3 --members "$(m 1),$(m 2),$(m 3),$(m 4),$(m 5)" --pubkey "$C" | tee policy.txt
      ```
      It prints the policy text (`xcrmsig1_…`), the pinned authentication key, and the release
      key, which starts `05`. Keep the members in the order 1 to 5.
      A key custodian who made their key at home (§4.3) already has their member: the
      `Authentication key` line, 66 hex characters starting `04`. Use that line in `--members`
      in their place.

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

- [ ] Show `policy.txt`. The reader reads the release key (`05…`, 66 characters)
      aloud in groups of four. The checker writes it on the printed copy, then reads it back.
- [ ] Do the same for the pinned authentication key (64 characters).
- [ ] **Swap roles and do both again.** Both written copies must match the screen and each
      other.
- [ ] Write the first 16 characters of the `SHA256SUMS` line for `policy.txt` on the paper too.
- [ ] Unmount: `sync && sudo umount /mnt/public`. Unplug `PUBLIC`.

### 5.7 Wipe

- [ ] Run `sudo poweroff`. The live system keeps everything in memory, so switching off
      erases the wallets' copies, the shares file and the shell history.
- [ ] Unplug the power for a minute. Take out the `LIVE` stick.
- [ ] Count the sticks: `KEY-1` to `KEY-5` and `KEY-C` in sealed envelopes with their holders,
      and `PUBLIC` with the founder.

## 6. After the ceremony: on the founder's computer

Do this in a checkout of `xcr-core`, with `xcr-desktop` checked out beside it. On Windows, use
Git Bash. Plug in `PUBLIC`; it is called `/e` below, so use its real drive letter.

1. Check the public record against the paper.
   ```bash
   cd /e && sha256sum -c SHA256SUMS && cat policy.txt && cd -
   ```
   Read the release key (`05…`) and the pinned authentication key aloud against both written copies once more.
2. Pin the keys everywhere.
   ```bash
   cd ~/src/xcr-core && git switch main && git pull
   C=$(sed -n 's/^Authentication key *: //p' /e/policy.txt)
   A=$(sed -n 's/^Release key *: //p' /e/policy.txt)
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
5. Tag `xcr-core` for the apps, and make its first signed updated version. Follow
   [RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md) §1, *Release tagging and push order*,
   for the version bump, then:
   ```bash
   git tag core-X.Y.Z && git push origin core-X.Y.Z
   git tag vX.Y.Z-testnet && git push origin vX.Y.Z-testnet
   ```
   - Create the `release-channels` branch once (§1, *Turning it on*).
   - When `release.yml` has published the updated version, approve it as in §7:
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
   Then publish an updated version of Credits Desktop, as in §7:
   - `scripts\publish-desktop-release.ps1 -BumpBuild`, then commit, and push the tag
     `desktop-X.Y.N`;
   - `scripts\publish-desktop-release.ps1 -ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_…> -ClassicalWallet <KEY-C>\release-C.wallet`;
   - when three key custodians have replied, the same script with `-AuthorisationKeys` their three lines.
   The `desktop-binaries` branch keeps serving installed apps; don't delete it.
7. Send every key custodian the `xcrmsig1_` policy text from `policy.txt`, which is public.
8. Put `KEY-C` back where it is kept. It is plugged in only to approve an updated version.

## 7. Approving an updated version

The release key already exists. An updated version does not make it again. Three key custodians
approve it, and so does the pinned authentication key.

1. The publish script checks that three builders made the same files. It stops if they did not.
   For the node and `xcr-cli`:
   ```bash
   scripts/publish-node-release.sh <tag> --policy <xcrmsig1_…> --wallet <KEY-C>/release-C.wallet
   ```
   For Credits Desktop, after the draft exists:
   ```powershell
   scripts\publish-desktop-release.ps1 -ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_…> -ClassicalWallet <KEY-C>\release-C.wallet
   ```
2. You approve it with your authentication key. The script does that and writes the manifest.
3. Send that file to three key custodians. Each one, on their own offline machine, reads the
   updated version, every file and every SHA-256, and runs the `release-cosign` line the script
   printed. If anything is not what they expected, they send nothing back. If it is, they send
   you the line `Authorisation key (send to the combiner): xcrshare1_…`. It is not secret.
4. You publish with those three lines. The same script puts them on the manifest and publishes:
   ```bash
   scripts/publish-node-release.sh <tag> --policy <xcrmsig1_…> --manifest <file> --authorisation-keys <line,line,line>
   ```
   ```powershell
   scripts\publish-desktop-release.ps1 -ReleaseTag desktop-X.Y.N -Policy <xcrmsig1_…> -AuthorisationKeys <line,line,line>
   ```

## 8. If the group changes

Add, remove, and update of a core maintainer use the same functions as an updated version. A key custodian does the action by producing an authorisation key with `release-cosign`. `release-combine` puts those keys on the new release key. Spot 0 is the founder. When the founder leaves, that spot stays empty and is not filled. It takes one more authorisation key than an updated version. With the five from this ceremony, an updated version needs 3 and a change to the group needs 4.

1. Write the change. One key custodian authentication key is created, updated, or removed. Spot 0, the founder's key, stays as it is.
   ```bash
   xcr-cli release-key-create --members <current keys> --key <new 66 hex> \
     --replaces <current authentication key>:<current release key> --out change.txt
   xcr-cli release-key-update --members <current keys> --key <old 66 hex> --new-key <new 66 hex> \
     --replaces <current authentication key>:<current release key> --out change.txt
   xcr-cli release-key-remove --members <current keys> --key <old 66 hex> \
     --replaces <current authentication key>:<current release key> --out change.txt
   ```
2. Send `change.txt` to the people who must sign. Each one, on their own offline machine, reads the old list and the new list and runs `release-cosign` on `change.txt`. If the change is not what they expected, they send nothing back. If it is, they send the line `Authorisation key (send to the combiner): xcrshare1_…`. It is not secret. That line is the key for this add, remove, or update.
3. Wait 30 days. A person who changes their mind is left out.
4. Combine the lines that are still in. The same command that finishes an updated version finishes this change:
   ```bash
   xcr-cli release-combine --policy <current xcrmsig1_…> --manifest change.txt --signatures <line,line,...>
   ```

They do not hold the ceremony again. In a group of 2, 3, or 4 every key has to produce an authorisation key, so two share holders of an empty seat rebuild that wallet only long enough to produce the key, then destroy the rebuilt copy. From 5 people upward the others can change one key custodian seat without that person's key ([UPGRADES.md](UPGRADES.md) §11, item 3).
