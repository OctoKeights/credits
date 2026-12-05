//! Fixed-input accept and refuse checks for every public STARK decision that is pure and fast.
//! A full STARK prove is not run: those paths are named `full_prove_not_in_suite`.

use xcr_types::{Address, ChainDomain, Hash32};

use crate::clean_origin::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, clean_leaf, clean_leaf_in_era,
    compute_exclusion_nullifier, prove_clean_origin, tx_binding_elements, verify_clean_origin,
};
use crate::field::{FieldElement, Fp, Fp3, P, batch_inverse};
use crate::fri::{coset_values, fold_coset, fold_layer};
use crate::holder_signal::{
    HolderChoice, HolderSignalProof, HolderSignalStatement, SpentKeyGaps, prove_holder_signal,
    signal_nullifier, verify_holder_signal,
};
use crate::merkle::{MerkleTree, hash_leaf, verify_batch, verify_path};
use crate::par::{first_match, threads};
use crate::poly::{coset_evaluate, coset_interpolate, domain_root, eval, intt, ntt};
use crate::pool::{
    EncryptedNote, MAX_MEMO_BYTES, MAX_NOTE_ERA, MAX_NOTE_VALUE, MultiEraNoteForest, Note,
    NoteFrontier, NoteTree, SpendingKey, TREE_DEPTH, anchor_key, create_note, digest_from_bytes,
    global_position, note_view_tag, nullifier, nullifier_domain, root_from_path,
};
use crate::pool_air::{
    LegacySweepStatement, SpendStatement, prove_spend, spend_trace, verify_legacy_sweep,
    verify_spend,
};
use crate::pool_innocence::{
    CarryError, CleanSet, InnocenceError, PoolInnocence, prove_pool_innocence, verify_pool_innocence,
};
use crate::pool_tx::{
    LegacyPoolSweep, PoolTx, address_from_uri, address_to_uri, build_legacy_sweep_pool_tx,
    build_pool_tx, note_bytes, note_from_bytes,
};
use crate::pq_reserves::{
    PqSolvencyProof, PqSolvencyStatement, build_pq_customer_tree, prove_pq_solvency,
    verify_pq_solvency,
};
use crate::proof::{Opening, StarkProof};
use crate::rpo_air::RpoChainAir;
use crate::transcript::Transcript;
use crate::{Layout, StarkError, StarkParams, VerifyError, verify};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-probe", Hash32([0x51; 32]));

fn yes(cond: bool, what: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.to_owned()) }
}

fn empty_proof() -> StarkProof {
    StarkProof {
        trace_root: Hash32::ZERO,
        composition_root: Hash32::ZERO,
        ood_trace: Vec::new(),
        ood_trace_next: Vec::new(),
        ood_composition: Vec::new(),
        fri_roots: Vec::new(),
        fri_remainder: Vec::new(),
        pow_nonce: 0,
        trace: Opening::default(),
        composition: Opening::default(),
        fri: Vec::new(),
    }
}

fn tiny_params() -> StarkParams {
    StarkParams {
        blowup: 16,
        queries: 1,
        grinding_bits: 0,
        fri_arity: 2,
        remainder_degree: 2,
    }
}

fn chain_air(steps: usize) -> RpoChainAir {
    RpoChainAir {
        steps,
        digest: [Fp::ONE; 4],
    }
}

/// The STARK pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines = vec![
        "component xcr-stark full_prove_not_in_suite field merkle fri poly transcript pool \
         pool_tx holder_signal clean_origin verifier"
            .to_owned(),
    ];
    lines.push(field()?);
    lines.push(merkle()?);
    lines.push(fri_and_poly()?);
    lines.push(transcript_and_soundness()?);
    lines.push(pool()?);
    lines.push(pool_tx()?);
    lines.push(holder_and_clean()?);
    lines.push(proofs()?);
    Ok(lines)
}

fn field() -> Result<String, String> {
    yes(
        Fp::new(P) == Fp::ZERO && Fp::new(P - 1).value() == P - 1,
        "stark.field the modulus did not reduce, or the last element did",
    )?;
    yes(
        Fp::from_canonical(P).is_none()
            && Fp::from_canonical(0) == Some(Fp::ZERO)
            && Fp::from_canonical(P - 1) == Some(Fp::new(P - 1)),
        "stark.field canonical decoding accepted p or refused a field element",
    )?;
    yes(
        Fp::new(P - 1) + Fp::ONE == Fp::ZERO && Fp::ZERO - Fp::ONE == Fp::new(P - 1),
        "stark.field addition or subtraction missed the field boundary",
    )?;
    yes(
        Fp::ZERO.inverse() == Fp::ZERO && Fp::ONE.inverse() == Fp::ONE,
        "stark.field zero did not invert to zero, or one did not invert to one",
    )?;
    yes(
        Fp::new(2) * Fp::new(2).inverse() == Fp::ONE,
        "stark.field two times its inverse was not one",
    )?;
    yes(
        Fp::read_bytes(&[]).is_none() && Fp::read_bytes(&P.to_le_bytes()).is_none(),
        "stark.field a short or non-canonical encoding was read",
    )?;
    yes(
        Fp::read_bytes(&1u64.to_le_bytes()) == Some(Fp::ONE),
        "stark.field the encoding of one was refused",
    )?;
    yes(
        Fp3::new(Fp::ONE, Fp::ZERO, Fp::ZERO).is_base()
            && !Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO).is_base(),
        "stark.field the base-field test was wrong",
    )?;
    yes(
        Fp3::read_bytes(&[0u8; 8]).is_none() && Fp3::read_bytes(&Fp3::ONE.write_owned()).is_some(),
        "stark.field an extension element round-trip failed",
    )?;
    let values = [Fp::new(1), Fp::new(2), Fp::new(4)];
    let inv = batch_inverse(&values);
    yes(
        values.iter().zip(&inv).all(|(v, i)| *v * *i == Fp::ONE)
            && batch_inverse::<Fp>(&[]).is_empty(),
        "stark.field a batch inverse was wrong, or the empty batch was not empty",
    )?;
    yes(
        domain_root(1) == Fp::ONE && domain_root(2) == Fp::new(P - 1),
        "stark.field the order-1 or order-2 root of unity was wrong",
    )?;
    Ok("stark.field p_reduces canonical=both_sides inv_zero=zero batch_inv=accept".to_owned())
}

trait WriteOwned {
    fn write_owned(&self) -> Vec<u8>;
}

impl WriteOwned for Fp3 {
    fn write_owned(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_bytes(&mut out);
        out
    }
}

fn merkle() -> Result<String, String> {
    let leaf = b"probe-leaf";
    let alone = hash_leaf(leaf);
    yes(
        verify_path(&alone, 0, leaf, &[]),
        "stark.merkle an empty path refused its own leaf",
    )?;
    yes(
        !verify_path(&Hash32::from_bytes([1; 32]), 0, leaf, &[]),
        "stark.merkle an empty path accepted a different root",
    )?;
    yes(
        !verify_batch(&alone, 0, &[], &[]),
        "stark.merkle an empty leaf list verified",
    )?;
    let one = MerkleTree::new(vec![alone]);
    let path = one.prove(0);
    yes(
        path.is_empty() && verify_path(&one.root(), 0, leaf, &path),
        "stark.merkle a one-leaf tree did not open",
    )?;
    yes(
        !verify_path(&one.root(), 0, b"tampered", &path),
        "stark.merkle a tampered one-leaf opening was accepted",
    )?;
    let leaves: [&[u8]; 2] = [b"left", b"right"];
    let tree = MerkleTree::new(leaves.iter().copied().map(hash_leaf).collect());
    let proof = tree.prove_batch(&[0]);
    let opened = [(0usize, leaves[0])];
    yes(
        verify_batch(&tree.root(), 1, &opened, &proof),
        "stark.merkle a one-leaf batch opening was refused",
    )?;
    let tampered = [(0usize, b"tampered".as_slice())];
    yes(
        !verify_batch(&tree.root(), 1, &tampered, &proof),
        "stark.merkle a tampered batch opening was accepted",
    )?;
    yes(
        !verify_path(&tree.root(), 2, leaves[0], &tree.prove(0)),
        "stark.merkle an index past the depth was accepted",
    )?;
    Ok("stark.merkle empty=refuse one_leaf=accept tampered=refuse".to_owned())
}

fn fri_and_poly() -> Result<String, String> {
    let beta = Fp3::new(Fp::new(3), Fp::ZERO, Fp::ZERO);
    let left = fold_coset(&[Fp3::ONE, Fp3::from(Fp::new(2))], Fp::ONE, beta);
    let right = fold_coset(&[Fp3::ONE, Fp3::from(Fp::new(4))], Fp::ONE, beta);
    yes(
        left != right,
        "stark.fri folding ignored a changed coset value",
    )?;
    let layer = [Fp3::ONE, Fp3::from(Fp::new(2))];
    let folded = fold_layer(&layer, 2, Fp::ONE, domain_root(2), beta);
    yes(
        folded.len() == 1 && coset_values(&layer, 2, 0) == layer,
        "stark.fri a two-value layer did not fold to one value",
    )?;
    yes(
        fold_layer(&[], 2, Fp::ONE, domain_root(2), beta).is_empty(),
        "stark.fri an empty layer did not fold to nothing",
    )?;
    yes(
        eval::<Fp>(&[], Fp::new(9)) == Fp::ZERO,
        "stark.poly an empty polynomial was not zero",
    )?;
    yes(
        eval(&[Fp::new(5), Fp::new(7)], Fp::new(3)) == Fp::new(26),
        "stark.poly horner evaluation of 5+7x at 3 was not 26",
    )?;
    let coeffs = vec![Fp::new(1), Fp::new(2), Fp::new(3), Fp::new(4)];
    let root = domain_root(4);
    yes(
        root != Fp::ONE && root.pow(4) == Fp::ONE,
        "stark.poly the order-4 root was not a primitive fourth root",
    )?;
    let mut forward = coeffs.clone();
    ntt(&mut forward, root);
    intt(&mut forward, root);
    yes(
        forward == coeffs,
        "stark.poly the inverse transform did not restore the coefficients",
    )?;
    let back = coset_interpolate(&coset_evaluate(&coeffs, Fp::new(3), 4), Fp::new(3));
    yes(
        back == coeffs,
        "stark.poly interpolation did not restore the coefficients",
    )?;
    Ok("stark.fri fold=depends_on_input empty=empty stark.poly eval=boundary ntt=roundtrip".to_owned())
}

fn transcript_and_soundness() -> Result<String, String> {
    let mut a = Transcript::new(b"xcr-stark-probe");
    let mut b = Transcript::new(b"xcr-stark-probe");
    yes(
        a.draw_fp() == b.draw_fp(),
        "stark.transcript the same label drew different field elements",
    )?;
    let mut pow = Transcript::new(b"xcr-stark-probe");
    yes(
        pow.check_pow(0, 0),
        "stark.transcript zero grinding bits refused nonce 0",
    )?;
    let mut hard = Transcript::new(b"xcr-stark-probe");
    yes(
        !hard.check_pow(0, 40),
        "stark.transcript nonce 0 passed 40 grinding bits",
    )?;
    let mut grind = Transcript::new(b"xcr-stark-probe");
    yes(
        grind.grind(0) == 0,
        "stark.transcript grinding zero bits did not return nonce 0",
    )?;
    yes(
        threads() >= 1 && first_match(|n| n == 2) == 2,
        "stark.par the first match was not 2",
    )?;
    let air = chain_air(1);
    let params = tiny_params();
    let lay = Layout::new(&air, &params)
        .map_err(|e| format!("stark.layout a small valid AIR was refused: {e}"))?;
    yes(
        lay.rows >= 2 && lay.width > 0,
        "stark.layout a valid layout had no rows",
    )?;
    yes(
        Layout::new(&air, &StarkParams { blowup: 3, ..params }).is_err(),
        "stark.layout a blowup that is not a power of two was accepted",
    )?;
    yes(
        Layout::new(&air, &StarkParams { queries: 0, ..params }).is_err(),
        "stark.layout zero queries were accepted",
    )?;
    yes(
        Layout::new(&chain_air(0), &params).is_err(),
        "stark.layout an empty trace was accepted",
    )?;
    let report = params
        .proven_security(&air)
        .map_err(|e| format!("stark.soundness a valid shape had no bound: {e}"))?;
    yes(
        report.proven_bits.is_finite(),
        "stark.soundness the proven bound was not a finite number",
    )?;
    yes(
        matches!(
            params.proven_security(&chain_air(0)),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.soundness an empty trace produced a bound",
    )?;
    yes(
        verify(&air, &empty_proof(), &params) == Err(VerifyError::Malformed),
        "stark.verifier an empty proof was not malformed",
    )?;
    let bytes = empty_proof().to_bytes();
    yes(
        StarkProof::from_bytes(&bytes).as_ref() == Some(&empty_proof())
            && StarkProof::from_bytes(&[]).is_none()
            && StarkProof::from_bytes(&bytes[..bytes.len().saturating_sub(1)]).is_none(),
        "stark.proof an empty proof did not round-trip, or a short encoding was accepted",
    )?;
    Ok("stark.transcript pow=both_sides stark.layout accept=small refuse=bad_params stark.verifier malformed=refuse full_prove_not_in_suite".to_owned())
}

fn pool() -> Result<String, String> {
    let alice = SpendingKey::from_seed(&[0x41; 32]);
    let bob = SpendingKey::from_seed(&[0x42; 32]);
    yes(
        create_note(&bob.address(), MAX_NOTE_VALUE + 1, b"", &[1; 32]).is_none(),
        "stark.pool a note above the 60-bit value was created",
    )?;
    yes(
        create_note(&bob.address(), 1, &vec![0u8; MAX_MEMO_BYTES + 1], &[1; 32]).is_none(),
        "stark.pool a memo past 512 bytes was created",
    )?;
    let (note, enc) = create_note(&bob.address(), MAX_NOTE_VALUE, b"", &[9; 32])
        .ok_or("stark.pool the maximum note value was refused")?;
    let (small, small_enc) = create_note(&bob.address(), 7, b"memo", &[8; 32])
        .ok_or("stark.pool a small note was refused")?;
    yes(
        bob.incoming_viewing_key().decrypt(&small_enc) == Some(small.clone())
            && alice.incoming_viewing_key().decrypt(&small_enc).is_none(),
        "stark.pool the recipient could not read the note, or someone else could",
    )?;
    let mut tampered = small_enc.clone();
    tampered.payload[0] ^= 1;
    yes(
        bob.incoming_viewing_key().decrypt(&tampered).is_none(),
        "stark.pool a flipped ciphertext decrypted",
    )?;
    let ivk = bob.incoming_viewing_key();
    yes(
        crate::pool::IncomingViewingKey::from_bytes(&[]).is_none()
            && crate::pool::IncomingViewingKey::from_bytes(&ivk.to_bytes()).is_some(),
        "stark.pool a viewing key did not round-trip, or empty bytes were accepted",
    )?;
    let fvk = bob.full_viewing_key();
    let nf = nullifier(&small.commitment(), &bob.nk, 0);
    yes(
        fvk.is_own_spend(&small, 0, &nf) && !fvk.is_own_spend(&small, 1, &nf),
        "stark.pool own-spend accepted the wrong position or refused the right one",
    )?;
    yes(
        !alice.full_viewing_key().is_own_spend(&small, 0, &nf),
        "stark.pool another wallet recognised the spend",
    )?;
    yes(
        !fvk.is_own_spend_in_era(&small, MAX_NOTE_ERA + 1, 0, &nf),
        "stark.pool an era past the maximum was treated as a spend",
    )?;
    yes(
        crate::pool::FullViewingKey::from_bytes(&[]).is_none()
            && crate::pool::FullViewingKey::from_bytes(&fvk.to_bytes()).is_some(),
        "stark.pool a full viewing key did not round-trip, or empty bytes were accepted",
    )?;
    let legacy = alice.legacy_sweep_key();
    yes(
        crate::pool::LegacySweepKey::from_bytes(&[]).is_none()
            && crate::pool::LegacySweepKey::from_uri("not-a-key").is_none()
            && crate::pool::LegacySweepKey::from_bytes(&legacy.to_bytes()).is_some()
            && crate::pool::LegacySweepKey::from_uri(&legacy.to_uri()).is_some(),
        "stark.pool a legacy key round-trip failed, or garbage was accepted",
    )?;
    yes(
        nullifier_domain(0).is_some()
            && nullifier_domain(global_position(MAX_NOTE_ERA, u32::MAX)).is_some()
            && nullifier_domain(global_position(MAX_NOTE_ERA + 1, 0)).is_none(),
        "stark.pool the nullifier domain accepted an era past the maximum or refused the last one",
    )?;
    yes(
        anchor_key(0, &note.commitment()) != anchor_key(1, &note.commitment()),
        "stark.pool era 0 and era 1 anchored a root the same way",
    )?;
    let mut non_canonical = [0u8; 32];
    non_canonical[..8].copy_from_slice(&P.to_le_bytes());
    yes(
        digest_from_bytes(&[]).is_none() && digest_from_bytes(&non_canonical).is_none(),
        "stark.pool a short or non-canonical digest was accepted",
    )?;
    yes(
        digest_from_bytes(&[0u8; 32]) == Some([Fp::ZERO; 4]),
        "stark.pool the zero digest was refused",
    )?;
    let mut tree = NoteTree::new();
    yes(
        tree.is_empty() && tree.path(0).is_none(),
        "stark.pool an empty tree opened a path",
    )?;
    let pos = tree.append(small.commitment());
    let path = tree
        .path(pos)
        .ok_or("stark.pool the appended leaf had no path")?;
    yes(
        path.len() == TREE_DEPTH
            && root_from_path(&small.commitment(), pos, &path) == tree.root(),
        "stark.pool the path did not rebuild the root",
    )?;
    let mut bad_path = path.clone();
    bad_path[0][0] += Fp::ONE;
    yes(
        root_from_path(&small.commitment(), pos, &bad_path) != tree.root(),
        "stark.pool a tampered sibling still rebuilt the root",
    )?;
    yes(
        tree.path(pos + 1).is_none(),
        "stark.pool a position past the leaves opened",
    )?;
    yes(
        NoteFrontier::from_bytes(&[]).is_some_and(|f| f.is_empty())
            && NoteFrontier::from_bytes(&[0]).is_none(),
        "stark.pool an empty frontier was refused, or one stray byte was accepted",
    )?;
    let mut too_long = vec![0u8; 8 + 32 * TREE_DEPTH];
    too_long[..8].copy_from_slice(&(1u64 << TREE_DEPTH).wrapping_add(1).to_le_bytes());
    yes(
        NoteFrontier::from_bytes(&too_long).is_none(),
        "stark.pool a frontier past 2^32 leaves was accepted",
    )?;
    let mut frontier = NoteFrontier::default();
    yes(
        frontier.append([Fp::ONE; 4]) == Some(0)
            && NoteFrontier::from_bytes(&frontier.to_bytes()).is_some_and(|f| f.len() == 1),
        "stark.pool a one-leaf frontier did not round-trip",
    )?;
    let mut forest = MultiEraNoteForest::new();
    let (era, at) = forest
        .append([Fp::ONE; 4])
        .ok_or("stark.pool the forest refused its first leaf")?;
    yes(
        era == 0 && at == 0 && forest.accepts_root(&forest.active_frontier.root()),
        "stark.pool the active root was not accepted",
    )?;
    yes(
        !forest.accepts_root(&[Fp::new(9); 4]),
        "stark.pool an unrelated root was accepted",
    )?;
    let (_next, frozen) = forest
        .rollover_era()
        .ok_or("stark.pool an era refused to roll")?;
    yes(
        forest.accepts_root(&frozen),
        "stark.pool a frozen era root was refused",
    )?;
    yes(
        note_view_tag(&[1; 32]) == note_view_tag(&[1; 32])
            && note_view_tag(&[1; 32]) != note_view_tag(&[2; 32]),
        "stark.pool the view tag was not stable, or ignored its input",
    )?;
    let _ = enc;
    Ok("stark.pool note=max_accept note=over_refuse decrypt=both_sides tree=accept tampered=refuse era=boundary".to_owned())
}

fn pool_tx() -> Result<String, String> {
    yes(
        note_from_bytes(&[]).is_none() && note_from_bytes(&[0u8; 16]).is_none(),
        "stark.pool_tx an empty or short note was parsed",
    )?;
    let bob = SpendingKey::from_seed(&[0x43; 32]);
    let (note, enc) = create_note(&bob.address(), 11, b"pay", &[4; 32])
        .ok_or("stark.pool_tx a note could not be built")?;
    let bytes = note_bytes(&enc);
    yes(
        note_from_bytes(&bytes).as_ref() == Some(&enc),
        "stark.pool_tx a well-formed note did not parse",
    )?;
    yes(
        note_from_bytes(&bytes[..bytes.len() - 1]).is_none(),
        "stark.pool_tx a note missing its last byte was parsed",
    )?;
    yes(
        address_from_uri("").is_none() && address_from_uri("address/shielded:zz").is_none(),
        "stark.pool_tx a blank or truncated address was parsed",
    )?;
    let uri = address_to_uri(&bob.address());
    yes(
        address_from_uri(&uri).as_ref() == Some(&bob.address()),
        "stark.pool_tx a shielded address did not round-trip",
    )?;
    let mut tx = bare_tx(vec![], 0);
    yes(
        tx.value_balance() == Some(0) && tx.statement(&CHAIN).is_some(),
        "stark.pool_tx a zero fee did not balance, or had no statement",
    )?;
    tx.fee = u64::MAX;
    yes(
        tx.value_balance().is_none(),
        "stark.pool_tx a fee that does not fit in i64 balanced",
    )?;
    tx.fee = 5;
    tx.deposit = Some(crate::pool_tx::Deposit {
        from: Address::from_bytes([2; 32]),
        amount: 8,
        public_key: xcr_crypto::PublicKey {
            scheme: xcr_crypto::SignatureScheme::Ed25519,
            merkle_root: Hash32::ZERO,
        },
        signature: Vec::new(),
    });
    yes(
        tx.value_balance() == Some(-3),
        "stark.pool_tx a deposit larger than the fee was not a negative balance",
    )?;
    tx.legacy_sweep = Some(LegacyPoolSweep {
        account: Address::from_bytes([1; 32]),
        owner: [Fp::ONE; 4],
        lk: [Fp::ONE; 4],
        amount: 1,
    });
    yes(
        tx.value_balance().is_none()
            && tx.statement(&CHAIN).is_none()
            && tx.legacy_statement(&CHAIN).is_none(),
        "stark.pool_tx a legacy sweep combined with a deposit still balanced",
    )?;
    let mut published = bare_tx(vec![enc.clone()], 0);
    yes(
        published.verify_proof(&CHAIN) == Err(VerifyError::Malformed),
        "stark.pool_tx an empty proof of one output was not malformed",
    )?;
    published.outputs.clear();
    yes(
        published.verify_proof(&CHAIN) == Err(VerifyError::BadStatement),
        "stark.pool_tx a transaction with no outputs was not a bad statement",
    )?;
    let round = bare_tx(vec![enc], 5);
    yes(
        PoolTx::from_bytes(&[]).is_none()
            && PoolTx::from_bytes(&round.to_bytes()).as_ref() == Some(&round),
        "stark.pool_tx empty bytes parsed, or a transaction did not round-trip",
    )?;
    let _ = note;
    Ok("stark.pool_tx empty=refuse short=refuse well_formed=accept uri=both_sides balance=boundary proof=refuse".to_owned())
}

fn bare_tx(outputs: Vec<EncryptedNote>, fee: u64) -> PoolTx {
    PoolTx {
        root: [Fp::ZERO; 4],
        era: 0,
        nullifiers: Vec::new(),
        outputs,
        fee,
        deposit: None,
        withdrawal: None,
        legacy_sweep: None,
        proof: empty_proof(),
    }
}

fn holder_and_clean() -> Result<String, String> {
    yes(
        HolderChoice::from_byte(0) == Some(HolderChoice::No)
            && HolderChoice::from_byte(1) == Some(HolderChoice::Yes)
            && HolderChoice::from_byte(2).is_none(),
        "stark.holder_signal the choice byte was decoded wrong",
    )?;
    let statement = HolderSignalStatement {
        snapshot_root: [Fp::ONE; 4],
        unspent_root: [Fp::ONE; 4],
        proposal: [3; 32],
        choice: HolderChoice::No,
        value: 1,
        signal_nullifier: [Fp::ONE; 4],
    };
    let wire = statement.to_bytes();
    yes(
        HolderSignalStatement::from_bytes(&wire) == Some(statement.clone())
            && HolderSignalStatement::from_bytes(&wire[..wire.len() - 1]).is_none(),
        "stark.holder_signal a statement did not round-trip, or a short one was accepted",
    )?;
    let mut huge = wire;
    huge[97..105].copy_from_slice(&(MAX_NOTE_VALUE + 1).to_le_bytes());
    yes(
        HolderSignalStatement::from_bytes(&huge).is_none(),
        "stark.holder_signal a value past 60 bits was accepted",
    )?;
    let spent = SpentKeyGaps::new([5u64]);
    yes(
        spent.gap_of(5).is_none() && spent.gap_of(0).is_none() && spent.gap_of(6).is_some(),
        "stark.holder_signal a spent key had a gap, or an open key did not",
    )?;
    let nf = signal_nullifier(&[Fp::ONE; 4], &[Fp::ONE; 4], &[3; 32]);
    yes(
        nf == signal_nullifier(&[Fp::ONE; 4], &[Fp::ONE; 4], &[3; 32])
            && nf != signal_nullifier(&[Fp::ONE; 4], &[Fp::ONE; 4], &[4; 32]),
        "stark.holder_signal the nullifier ignored the proposal",
    )?;
    let witness = CleanOriginWitness {
        ask: [Fp::ONE; 4],
        nk: [Fp::ONE; 4],
        value: 1,
        rcv: [Fp::ONE; 3],
        pool_position: 0,
        pool_era: 0,
        position: 0,
        merkle_siblings: Vec::new(),
    };
    yes(
        matches!(
            prove_holder_signal([Fp::ONE; 4], &spent, &witness, [3; 32], HolderChoice::No, [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.holder_signal an empty Merkle path started a proof",
    )?;
    yes(
        verify_holder_signal(
            &HolderSignalStatement {
                value: MAX_NOTE_VALUE + 1,
                ..statement.clone()
            },
            &HolderSignalProof(CleanOriginProof {
                tree_depth: 1,
                stark_proof: empty_proof(),
            }),
        ) == Err(VerifyError::BadStatement),
        "stark.holder_signal a value past 60 bits reached the verifier",
    )?;
    yes(
        verify_holder_signal(
            &HolderSignalStatement {
                value: 1,
                ..statement.clone()
            },
            &HolderSignalProof(CleanOriginProof {
                tree_depth: 0,
                stark_proof: empty_proof(),
            }),
        ) == Err(VerifyError::BadStatement),
        "stark.holder_signal depth 0 was not a bad statement",
    )?;

    let clean = CleanOriginStatement {
        association_root: [Fp::ONE; 4],
        spend_nullifier: [Fp::ONE; 4],
        exclusion_nullifier: [Fp::ONE; 4],
        tx_binding: [7; 32],
    };
    yes(
        CleanOriginStatement::from_bytes(&clean.to_bytes()) == Some(clean.clone())
            && CleanOriginStatement::from_bytes(&[0u8; 8]).is_none(),
        "stark.clean_origin a statement did not round-trip, or a short one was accepted",
    )?;
    yes(
        tx_binding_elements(&[9; 32]).len() == 8,
        "stark.clean_origin the binding did not expand to eight field elements",
    )?;
    let cm = [Fp::new(3); 4];
    yes(
        clean_leaf(&cm, 1) == clean_leaf_in_era(&cm, 0, 1)
            && clean_leaf_in_era(&cm, 0, 1) != clean_leaf_in_era(&cm, 1, 1),
        "stark.clean_origin era 0 did not match the plain leaf, or era 1 matched it",
    )?;
    let bound = compute_exclusion_nullifier(&cm, &[Fp::ONE; 4], &[7; 32]);
    yes(
        bound == compute_exclusion_nullifier(&cm, &[Fp::ONE; 4], &[7; 32])
            && bound != compute_exclusion_nullifier(&cm, &[Fp::ONE; 4], &[8; 32]),
        "stark.clean_origin the exclusion nullifier ignored the binding",
    )?;
    yes(
        matches!(
            prove_clean_origin([Fp::ONE; 4], &witness, [7; 32], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.clean_origin an empty Merkle path started a proof",
    )?;
    let deep = CleanOriginWitness {
        position: 2,
        merkle_siblings: vec![[Fp::ZERO; 4]],
        ..witness.clone()
    };
    yes(
        matches!(
            prove_clean_origin([Fp::ONE; 4], &deep, [7; 32], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.clean_origin a position past the depth started a proof",
    )?;
    let rich = CleanOriginWitness {
        value: MAX_NOTE_VALUE + 1,
        merkle_siblings: vec![[Fp::ZERO; 4]],
        ..witness.clone()
    };
    yes(
        matches!(
            prove_clean_origin([Fp::ONE; 4], &rich, [7; 32], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.clean_origin a value past 60 bits started a proof",
    )?;
    let future = CleanOriginWitness {
        pool_era: MAX_NOTE_ERA + 1,
        merkle_siblings: vec![[Fp::ZERO; 4]],
        ..witness.clone()
    };
    yes(
        matches!(
            prove_clean_origin([Fp::ONE; 4], &future, [7; 32], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.clean_origin an era past the maximum started a proof",
    )?;
    let mismatch = CleanOriginWitness {
        merkle_siblings: vec![[Fp::ZERO; 4]],
        ..witness
    };
    yes(
        matches!(
            prove_clean_origin([Fp::new(9); 4], &mismatch, [7; 32], [1; 32]),
            Err(StarkError::ConstraintsNotSatisfied)
        ),
        "stark.clean_origin a path that misses the root started a proof",
    )?;
    yes(
        verify_clean_origin(
            &clean,
            &CleanOriginProof {
                tree_depth: 0,
                stark_proof: empty_proof(),
            },
        ) == Err(VerifyError::BadStatement),
        "stark.clean_origin depth 0 was not a bad statement",
    )?;
    yes(
        matches!(
            verify_clean_origin(
                &clean,
                &CleanOriginProof {
                    tree_depth: 1,
                    stark_proof: empty_proof(),
                },
            ),
            Err(VerifyError::Malformed)
        ),
        "stark.clean_origin an empty proof at depth 1 was not malformed",
    )?;
    yes(
        CleanOriginProof::from_bytes(&[]).is_none()
            && CleanOriginProof::from_bytes(&[0]).is_none()
            && CleanOriginProof::from_bytes(&[33]).is_none(),
        "stark.clean_origin an empty or out-of-range proof depth was parsed",
    )?;
    Ok("stark.holder_signal choice=both_sides path=refuse stark.clean_origin path=refuse root=refuse empty_proof=malformed full_prove_not_in_suite".to_owned())
}

fn proofs() -> Result<String, String> {
    let bad_spend = SpendStatement {
        root: [Fp::ONE; 4],
        era: 0,
        nullifiers: vec![[Fp::ONE; 4]; 3],
        commitments: vec![[Fp::ONE; 4]],
        value_balance: 0,
        binding: [0; 32],
    };
    yes(
        verify_spend(&bad_spend, &empty_proof()) == Err(VerifyError::BadStatement),
        "stark.pool_air three inputs were not a bad statement",
    )?;
    let shaped = SpendStatement {
        nullifiers: Vec::new(),
        commitments: vec![[Fp::ONE; 4]],
        ..bad_spend
    };
    yes(
        verify_spend(&shaped, &empty_proof()) == Err(VerifyError::Malformed),
        "stark.pool_air an empty proof of a deposit shape was not malformed",
    )?;
    let huge = Note {
        owner: [Fp::ONE; 4],
        value: MAX_NOTE_VALUE + 1,
        r: [Fp::ZERO; 3],
        memo: Vec::new(),
    };
    yes(
        matches!(
            prove_spend([Fp::ONE; 4], &[], &[huge], [0; 32], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.pool_air an oversized output started a proof",
    )?;
    let small = Note {
        owner: [Fp::ONE; 4],
        value: 1,
        r: [Fp::ONE; 3],
        memo: Vec::new(),
    };
    yes(
        spend_trace([Fp::ONE; 4], &[], &[small], [0; 32]).is_ok(),
        "stark.pool_air a one-output deposit trace was refused before proving",
    )?;
    yes(
        matches!(
            build_pool_tx(&CHAIN, [Fp::ZERO; 4], &[], &[], 0, None, None, [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.pool_tx a transaction with no outputs started a proof",
    )?;
    let dummy = (
        Note {
            owner: [Fp::ZERO; 4],
            value: 1,
            r: [Fp::ZERO; 3],
            memo: Vec::new(),
        },
        EncryptedNote {
            cm: [Fp::ZERO; 4],
            kem_ciphertext: Vec::new(),
            payload: Vec::new(),
            mac: [0; 32],
        },
    );
    yes(
        matches!(
            build_legacy_sweep_pool_tx(
                &CHAIN,
                [Fp::ZERO; 4],
                Address::from_bytes([1; 32]),
                &[],
                dummy,
                0,
                [1; 32],
            ),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.pool_tx a legacy sweep with no inputs started a proof",
    )?;
    let legacy = LegacySweepStatement {
        root: [Fp::ONE; 4],
        era: 0,
        owner: [Fp::ONE; 4],
        lk: [Fp::ONE; 4],
        nullifiers: vec![[Fp::new(2); 4]],
        commitments: vec![[Fp::new(3); 4]],
        value_balance: 1,
        binding: [0; 32],
    };
    yes(
        verify_legacy_sweep(&legacy, &empty_proof()) == Err(VerifyError::Malformed),
        "stark.pool_air an empty legacy proof was not malformed",
    )?;
    yes(
        verify_legacy_sweep(
            &LegacySweepStatement {
                value_balance: 0,
                ..legacy
            },
            &empty_proof(),
        ) == Err(VerifyError::BadStatement),
        "stark.pool_air a zero-value legacy sweep was not a bad statement",
    )?;

    let tx = bare_tx(Vec::new(), 0);
    yes(
        verify_pool_innocence(&CHAIN, &tx, &PoolInnocence { proofs: Vec::new() }, &[])
            == Err(InnocenceError::NoShieldedInputs),
        "stark.pool_innocence a transaction with no inputs was not refused",
    )?;
    let mut spent = tx.clone();
    spent.nullifiers.push([Fp::ONE; 4]);
    yes(
        verify_pool_innocence(&CHAIN, &spent, &PoolInnocence { proofs: Vec::new() }, &[])
            == Err(InnocenceError::WrongProofCount),
        "stark.pool_innocence a missing proof was not refused",
    )?;
    let empty_origin = CleanOriginProof {
        tree_depth: 1,
        stark_proof: empty_proof(),
    };
    let wrong_note = PoolInnocence {
        proofs: vec![(
            CleanOriginStatement {
                association_root: [Fp::ONE; 4],
                spend_nullifier: [Fp::new(9); 4],
                exclusion_nullifier: [Fp::ONE; 4],
                tx_binding: [0; 32],
            },
            empty_origin.clone(),
        )],
    };
    yes(
        verify_pool_innocence(&CHAIN, &spent, &wrong_note, &[])
            == Err(InnocenceError::NullifierNotCovered),
        "stark.pool_innocence a proof about another note was accepted",
    )?;
    let wrong_tx = PoolInnocence {
        proofs: vec![(
            CleanOriginStatement {
                association_root: [Fp::ONE; 4],
                spend_nullifier: spent.nullifiers[0],
                exclusion_nullifier: [Fp::ONE; 4],
                tx_binding: [0; 32],
            },
            empty_origin.clone(),
        )],
    };
    yes(
        verify_pool_innocence(&CHAIN, &spent, &wrong_tx, &[])
            == Err(InnocenceError::NotThisTransaction),
        "stark.pool_innocence a proof bound to another transaction was accepted",
    )?;
    let wrong_root = PoolInnocence {
        proofs: vec![(
            CleanOriginStatement {
                association_root: [Fp::ONE; 4],
                spend_nullifier: spent.nullifiers[0],
                exclusion_nullifier: [Fp::ONE; 4],
                tx_binding: spent.tx_id(&CHAIN).0,
            },
            empty_origin,
        )],
    };
    yes(
        verify_pool_innocence(&CHAIN, &spent, &wrong_root, &[])
            == Err(InnocenceError::RootNotAccepted),
        "stark.pool_innocence a proof against an unaccepted root was accepted",
    )?;
    yes(
        matches!(
            prove_pool_innocence(&CHAIN, &spent, &[], &[], [Fp::ONE; 4], [1; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.pool_innocence an empty witness started a proof",
    )?;
    yes(
        PoolInnocence::from_bytes(&[]).is_none()
            && (PoolInnocence { proofs: Vec::new() }).association_root().is_none(),
        "stark.pool_innocence empty bytes parsed, or an empty proof named a root",
    )?;
    let mut set = CleanSet::new();
    yes(
        CleanSet::from_bytes(&set.to_bytes()).is_some() && CleanSet::from_bytes(b"nope").is_none(),
        "stark.pool_innocence an empty clean set did not round-trip, or garbage parsed",
    )?;
    let cm = [Fp::new(6); 4];
    yes(
        set.add_notes(&[(cm, 0)]) == 1 && set.add_notes(&[(cm, 0)]) == 0,
        "stark.pool_innocence a note was not added once",
    )?;
    yes(
        set.contains(&cm, 0) && !set.contains(&cm, 1),
        "stark.pool_innocence membership ignored the position",
    )?;
    yes(
        matches!(
            set.carry_forward(&CHAIN, &bare_tx(Vec::new(), 0), &PoolInnocence { proofs: Vec::new() }, &[]),
            Err(CarryError::Innocence(InnocenceError::NoShieldedInputs))
        ),
        "stark.pool_innocence carry-forward accepted a transaction with no inputs",
    )?;

    yes(
        build_pq_customer_tree(&[]).is_err(),
        "stark.pq_reserves an empty customer list built a tree",
    )?;
    yes(
        build_pq_customer_tree(&[([Fp::ONE; 4], MAX_NOTE_VALUE + 1, [Fp::ZERO; 3])]).is_err(),
        "stark.pq_reserves a balance past 60 bits built a tree",
    )?;
    yes(
        build_pq_customer_tree(&[
            ([Fp::ONE; 4], 1 << 59, [Fp::ZERO; 3]),
            ([Fp::new(2); 4], 1 << 59, [Fp::ZERO; 3]),
        ])
        .is_err(),
        "stark.pq_reserves two balances that sum past 60 bits built a tree",
    )?;
    let (root, total, entries) = build_pq_customer_tree(&[([Fp::ONE; 4], 4, [Fp::new(1); 3])])
        .map_err(|e| format!("stark.pq_reserves one customer was refused: {e}"))?;
    yes(
        total == 4 && entries[0].verify_against_root(&root),
        "stark.pq_reserves the customer opening did not match its root",
    )?;
    let mut lied = entries[0].clone();
    lied.balance_bits = 5;
    yes(
        !lied.verify_against_root(&root),
        "stark.pq_reserves a changed balance still matched the root",
    )?;
    yes(
        matches!(
            prove_pq_solvency(root, 2, 1, &[0; 32]),
            Err(StarkError::InvalidTrace(_))
        ),
        "stark.pq_reserves an insolvent statement started a proof",
    )?;
    yes(
        verify_pq_solvency(&PqSolvencyProof {
            statement: PqSolvencyStatement {
                customer_tree_root: root,
                liability_commitment: [Fp::ONE; 4],
                public_assets_bits: MAX_NOTE_VALUE + 1,
            },
            stark_proof: empty_proof(),
        }) == Err(VerifyError::BadStatement),
        "stark.pq_reserves assets past 60 bits were not a bad statement",
    )?;
    yes(
        verify_pq_solvency(&PqSolvencyProof {
            statement: PqSolvencyStatement {
                customer_tree_root: root,
                liability_commitment: [Fp::ONE; 4],
                public_assets_bits: 1,
            },
            stark_proof: empty_proof(),
        }) == Err(VerifyError::Malformed),
        "stark.pq_reserves an empty solvency proof was not malformed",
    )?;
    Ok("stark.pool_air shape=refuse empty_proof=malformed stark.pool_innocence count=refuse stark.pq_reserves tree=both_sides full_prove_not_in_suite".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
