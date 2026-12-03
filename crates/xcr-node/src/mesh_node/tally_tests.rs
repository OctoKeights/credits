// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn importing_tallies_twice_counts_them_once() {
    let a = Address::from_bytes([1; 32]);
    let b = Address::from_bytes([2; 32]);
    let c = Address::from_bytes([3; 32]);
    let peer = BTreeMap::from([(a, Amount::from_bits(100)), (b, Amount::from_bits(50))]);
    let mut local = BTreeMap::from([(a, Amount::from_bits(40)), (c, Amount::from_bits(9))]);
    let first = tally_deltas(&local, &peer);
    assert_eq!(
        first,
        vec![(a, Amount::from_bits(60)), (b, Amount::from_bits(50))]
    );
    for (addr, d) in first {
        let e = local.entry(addr).or_insert(Amount::ZERO);
        *e = e.checked_add(d).unwrap();
    }
    assert!(
        tally_deltas(&local, &peer).is_empty(),
        "a second import adds nothing"
    );
    assert_eq!(
        local[&c],
        Amount::from_bits(9),
        "tallies the peer lacks are kept"
    );
}
