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

//! The network marker file that stops a data folder being opened on the wrong network.

use super::*;

/// The file in a data folder naming the network, and the run of it, that the folder's chain
/// belongs to ([`NetworkProfile::run`]).
pub const NETWORK_FILE: &str = "network.txt";

pub(super) fn network_file_line(network: NetworkProfile) -> String {
    format!("{} run {}", network.chain_id(), network.run())
}

/// Refuses a data folder whose chain belongs to another network, or to an earlier run of the
/// practice network, before anything in it is read or written: a node that carried on from an
/// earlier run would follow a chain nobody else has. A new or empty folder is marked as this
/// network's; so is a mainnet or devnet folder from before the mark existed.
pub fn check_data_folder_network(data_dir: &Path, network: NetworkProfile) -> io::Result<()> {
    let path = data_dir.join(NETWORK_FILE);
    let expected = network_file_line(network);
    match fs::read_to_string(&path) {
        Ok(found) if found.trim() == expected => Ok(()),
        Ok(found) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} holds the chain of {}, not {expected}. Move it aside (or choose another --data-dir) and start again; this node then catches up from its peers",
                data_dir.display(),
                found.trim()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let has_chain = fs::metadata(data_dir.join("credit.wal")).is_ok_and(|m| m.len() > 0);
            if has_chain && network == NetworkProfile::TestnetBeta {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} holds the chain of an earlier run of the practice network, which has started again from epoch 0 (run {}). Move it aside (or choose another --data-dir) and start again",
                        data_dir.display(),
                        network.run()
                    ),
                ));
            }
            fs::write(&path, format!("{expected}\n"))
        }
        Err(e) => Err(e),
    }
}

/// Moves `data_dir` aside, to a sibling named after the run it held, if it holds a chain this
/// node would refuse ([`check_data_folder_network`]). For apps that keep a node folder of their
/// own, such as Credits Desktop; an operator's `--data-dir` is never moved. Returns where it went.
pub fn set_aside_refused_data_folder(
    data_dir: &Path,
    network: NetworkProfile,
) -> io::Result<Option<PathBuf>> {
    if !data_dir.exists() || check_data_folder_network(data_dir, network).is_ok() {
        return Ok(None);
    }
    let name = data_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "node".to_owned());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let aside = data_dir.with_file_name(format!("{name}-earlier-run-{stamp}"));
    xcr_durable_fs::rename_durably(data_dir, &aside)?;
    Ok(Some(aside))
}
