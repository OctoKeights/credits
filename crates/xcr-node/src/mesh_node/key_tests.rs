// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

use super::*;

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-node-keys-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn file(magic: [u8; 8], seed: [u8; 32]) -> Vec<u8> {
    [magic.as_slice(), seed.as_slice()].concat()
}

#[test]
fn an_old_node_identity_is_replaced_and_kept() {
    let dir = temp("identity");
    let old_seed = [42u8; 32];
    fs::write(
        dir.join("node_identity.bin"),
        file(NODE_KEY_MAGIC, old_seed),
    )
    .unwrap();
    let id = load_or_create_node_identity(&dir).unwrap();
    assert_ne!(id.address(), PeerIdentity::from_seed(old_seed).address());
    let raw = fs::read(dir.join("node_identity.bin")).unwrap();
    assert!(xcr_sdk::is_current_seed(raw[8..40].try_into().unwrap()));
    assert_eq!(
        fs::read(dir.join("node_identity.earlier-build.bin")).unwrap(),
        file(NODE_KEY_MAGIC, old_seed)
    );
    // A current identity is kept as it is, and only this user can read it.
    assert_eq!(
        load_or_create_node_identity(&dir).unwrap().address(),
        id.address()
    );
    assert!(
        xcr_secrets::is_owner_only(&dir.join("node_identity.bin")),
        "the node identity is readable by other users"
    );
    // A current key left as a normal file is rewritten private, with the same identity.
    let raw = fs::read(dir.join("node_identity.bin")).unwrap();
    fs::write(dir.join("node_identity.bin"), &raw).unwrap();
    assert_eq!(
        load_or_create_node_identity(&dir).unwrap().address(),
        id.address()
    );
    assert!(
        xcr_secrets::is_owner_only(&dir.join("node_identity.bin")),
        "a world-readable identity was left as it was"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_data_folder_from_another_network_or_run_is_refused() {
    // A new folder is marked as this network's, and opens again.
    let dir = temp("network-new");
    check_data_folder_network(&dir, NetworkProfile::TestnetBeta).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join(NETWORK_FILE)).unwrap().trim(),
        format!(
            "xcr-testnet-beta-2027 run {}",
            xcr_consensus::PRACTICE_NETWORK_RUN
        )
    );
    check_data_folder_network(&dir, NetworkProfile::TestnetBeta).unwrap();
    // The same folder isn't mainnet's.
    let err = check_data_folder_network(&dir, NetworkProfile::Mainnet).unwrap_err();
    assert!(err.to_string().contains("xcr-testnet-beta-2027"), "{err}");

    // A practice-network chain from before the mark is an earlier run: refused, untouched.
    let old = temp("network-old-run");
    fs::write(old.join("credit.wal"), b"old chain").unwrap();
    let err = check_data_folder_network(&old, NetworkProfile::TestnetBeta).unwrap_err();
    assert!(err.to_string().contains("earlier run"), "{err}");
    assert!(!old.join(NETWORK_FILE).exists());
    // An app moves its own folder aside and starts fresh.
    let aside = set_aside_refused_data_folder(&old, NetworkProfile::TestnetBeta)
        .unwrap()
        .unwrap();
    assert!(aside.join("credit.wal").exists() && !old.exists());
    assert_eq!(
        set_aside_refused_data_folder(&old, NetworkProfile::TestnetBeta).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(&aside);

    // A devnet or mainnet folder from before the mark is adopted.
    let dev = temp("network-devnet");
    fs::write(dev.join("credit.wal"), b"devnet chain").unwrap();
    check_data_folder_network(&dev, NetworkProfile::LocalDevnet).unwrap();
    assert!(dev.join(NETWORK_FILE).exists());
}

#[test]
fn an_old_miner_wallet_is_refused_on_mainnet_only() {
    let dir = temp("miner");
    fs::write(
        dir.join("miner.wallet"),
        file(WALLET_FILE_MAGIC, [42u8; 32]),
    )
    .unwrap();
    let err = load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::Mainnet).unwrap_err();
    assert!(err.to_string().contains("earlier build"), "{err}");
    assert!(load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::TestnetBeta).is_ok());

    // A missing one is made fresh, with this version's mark.
    fs::remove_file(dir.join("miner.wallet")).unwrap();
    assert!(load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::Mainnet).is_ok());
    let raw = fs::read(dir.join("miner.wallet")).unwrap();
    assert!(xcr_sdk::is_current_seed(raw[8..40].try_into().unwrap()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn key_files_from_a_newer_version_are_refused_and_left_as_they_are() {
    // A node identity a newer version wrote stops the node instead of being replaced.
    let dir = temp("newer-identity");
    let newer = file(*b"XCRNKEY2", xcr_secrets::new_master_seed());
    fs::write(dir.join("node_identity.bin"), &newer).unwrap();
    let err = load_or_create_node_identity(&dir).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
    assert!(err.to_string().contains("newer version"), "{err}");
    assert_eq!(fs::read(dir.join("node_identity.bin")).unwrap(), newer);

    // One that is not an identity at all is moved aside, never overwritten.
    fs::write(dir.join("node_identity.bin"), b"not a key").unwrap();
    load_or_create_node_identity(&dir).unwrap();
    assert_eq!(
        fs::read(dir.join("node_identity.unreadable.bin")).unwrap(),
        b"not a key"
    );
    let _ = fs::remove_dir_all(&dir);

    // Likewise a miner wallet from a newer version, plain or sealed.
    let dir = temp("newer-miner");
    for magic in [*b"XCRSEED2", *b"XCRENC07"] {
        let newer = file(magic, [42u8; 32]);
        fs::write(dir.join("miner.wallet"), &newer).unwrap();
        let err =
            load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::TestnetBeta).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
        assert!(err.to_string().contains("upgrade"), "{err}");
        assert_eq!(fs::read(dir.join("miner.wallet")).unwrap(), newer);
    }
    // A new one is private to the node's user.
    fs::remove_file(dir.join("miner.wallet")).unwrap();
    load_or_create_miner_wallet_pubkey(&dir, NetworkProfile::TestnetBeta).unwrap();
    #[cfg(any(unix, windows))]
    assert!(xcr_secrets::is_owner_only(&dir.join("miner.wallet")));
    let _ = fs::remove_dir_all(&dir);
}
