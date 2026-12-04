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

//! Keeps the workspace in three layers, so that what forces every node to upgrade stays apart
//! from what can change freely (`docs/UPGRADES.md` §10).
//!
//! - **Rules:** what every node must compute identically. A change here can split the network.
//! - **Node:** how a node talks, stores and updates itself. It rolls out node by node.
//! - **Client:** wallets and tools. They change without any node noticing.
//!
//! A layer may depend on the layers above it in this list and never on one below. So a wallet
//! feature cannot reach into a node, and nothing a wallet or a node does can leak into the rules.
//! Every crate in the workspace must be given a layer here; a new crate fails this test until it
//! is.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Layer {
    Rules,
    Node,
    Client,
}

const LAYERS: &[(&str, Layer)] = &[
    ("xcr-types", Layer::Rules),
    ("xcr-codec", Layer::Rules),
    ("xcr-os-rng", Layer::Rules),
    ("xcr-crypto", Layer::Rules),
    ("xcr-ponc", Layer::Rules),
    ("xcr-zk", Layer::Rules),
    ("xcr-stark", Layer::Rules),
    ("xcr-consensus", Layer::Rules),
    ("xcr-contracts", Layer::Rules),
    ("xcr-wire", Layer::Rules),
    ("xcr-kernel", Layer::Rules),
    ("xcr-state", Layer::Rules),
    ("xcr-ops", Layer::Rules),
    ("xcr-net", Layer::Node),
    ("xcr-durable-fs", Layer::Node),
    ("xcr-storage", Layer::Node),
    ("xcr-release", Layer::Node),
    ("xcr-secrets", Layer::Node),
    ("xcr-gpu-sys", Layer::Node),
    ("xcr-node", Layer::Node),
    ("xcr-sdk", Layer::Client),
    ("xcr-wallet", Layer::Client),
    ("xcr-cli", Layer::Client),
    ("xcr-bench-fuzz", Layer::Client),
    ("xcr-claims", Layer::Client),
    ("xcr-sim", Layer::Client),
    ("xcr-testnet", Layer::Client),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn layer_of(name: &str) -> Option<Layer> {
    LAYERS.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

/// The workspace crates `name` is built with: its `[dependencies]` and `[build-dependencies]`.
/// What only its tests use (`[dev-dependencies]`) is not part of what it ships.
fn shipped_deps(name: &str) -> Vec<String> {
    let manifest =
        fs::read_to_string(crates_dir().join(name).join("Cargo.toml")).expect("read manifest");
    let mut deps = Vec::new();
    let mut shipped = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            shipped = line == "[dependencies]" || line == "[build-dependencies]";
        } else if shipped
            && let Some((dep, _)) = line.split_once('=')
            && dep.trim().starts_with("xcr-")
        {
            deps.push(dep.trim().to_owned());
        }
    }
    deps
}

#[test]
fn every_workspace_crate_has_a_layer() {
    let mut on_disk: Vec<String> = fs::read_dir(crates_dir())
        .expect("read crates directory")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = LAYERS.iter().map(|(n, _)| (*n).to_owned()).collect();
    listed.sort();
    assert_eq!(
        on_disk, listed,
        "give every crate a layer in LAYERS (and remove crates that no longer exist)"
    );
}

#[test]
fn no_crate_depends_on_a_layer_below_its_own() {
    let mut problems = Vec::new();
    for (name, layer) in LAYERS {
        for dep in shipped_deps(name) {
            let dep_layer =
                layer_of(&dep).unwrap_or_else(|| panic!("{name} depends on unlisted crate {dep}"));
            if dep_layer > *layer {
                problems.push(format!(
                    "{name} ({layer:?}) may not depend on {dep} ({dep_layer:?})"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
