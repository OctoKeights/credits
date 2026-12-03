// SPDX-License-Identifier: Apache-2.0

use super::default_miner_threads;

#[test]
fn default_mining_leaves_half_the_cores_for_validation() {
    assert_eq!(default_miner_threads(1), 1);
    assert_eq!(default_miner_threads(2), 1);
    assert_eq!(default_miner_threads(16), 8);
    assert_eq!(default_miner_threads(128), 32);
}
