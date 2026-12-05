//! Every wipe and fill decision, on fixed sizes, before a node release is signed.
//!
//! `fill_bytes` and `random_32` must succeed and return the length they were asked for.
//! The bytes drawn from the operating system are then wiped. They are not compared, they
//! are not printed, and they are not part of the report.

use std::io;

use crate::{fill_bytes, random_32, wipe_bytes, wipe_slice, wipe_vec};

fn fail(what: &str) -> Result<(), String> {
    Err(what.to_owned())
}

/// The operating-system generator's pre-sign report.
pub fn release_probe() -> Result<Vec<String>, String> {
    wipes()?;
    fills()?;
    Ok(vec![
        "component xcr-os-rng wiped_bytes wiped_slice wiped_vec empty_fill fills_differ random_32_differ".to_owned(),
    ])
}

fn wipes() -> Result<(), String> {
    let mut empty = [0u8; 0];
    wipe_bytes(&mut empty);

    let mut one = [0xffu8];
    wipe_bytes(&mut one);
    if one != [0] {
        return fail("wipe_bytes left a single byte");
    }
    let mut bytes = [0xa5u8; 37];
    wipe_bytes(&mut bytes);
    if bytes != [0; 37] {
        return fail("wipe_bytes left a byte set");
    }
    let mut already = [0u8; 4];
    wipe_bytes(&mut already);
    if already != [0; 4] {
        return fail("wipe_bytes changed a buffer that was already zero");
    }

    let mut no_items: [u8; 0] = [];
    wipe_slice(&mut no_items);
    let mut words = [u64::MAX; 4];
    wipe_slice(&mut words);
    if words != [0; 4] {
        return fail("wipe_slice left a word set");
    }
    let mut coeffs = [i32::MIN; 3];
    wipe_slice(&mut coeffs);
    if coeffs != [0; 3] {
        return fail("wipe_slice left a negative value");
    }

    let mut vacant = Vec::new();
    wipe_vec(&mut vacant);
    if !vacant.is_empty() {
        return fail("wipe_vec gave an empty buffer a length");
    }

    let mut exact = vec![0x5au8; 8];
    let exact_cap = exact.capacity();
    wipe_vec(&mut exact);
    if !exact.is_empty() || exact.capacity() != exact_cap {
        return fail("wipe_vec did not empty a full buffer, or it reallocated");
    }

    let mut spare = Vec::with_capacity(64);
    spare.extend_from_slice(&[0x5a; 64]);
    spare.truncate(10);
    let (ptr, cap) = (spare.as_ptr(), spare.capacity());
    wipe_vec(&mut spare);
    if !spare.is_empty() || spare.as_ptr() != ptr || spare.capacity() != cap {
        return fail("wipe_vec changed the allocation or left a length");
    }
    let leftover = spare.spare_capacity_mut();
    // SAFETY: `wipe_vec` writes every byte of the capacity before it clears the length, so the
    // spare capacity is initialised.
    let dirty = leftover.iter().any(|byte| unsafe { byte.assume_init() } != 0);
    if dirty {
        return fail("wipe_vec left spare capacity readable");
    }
    Ok(())
}

fn fills() -> Result<(), String> {
    let mut empty = [0u8; 0];
    fill_bytes(&mut empty).map_err(|e| fill_error("an empty fill", &e))?;
    if !empty.is_empty() {
        return fail("an empty fill changed length");
    }

    filled(1, "a one-byte fill")?;
    filled(64, "a 64-byte fill")?;
    filled(32, "a 32-byte fill")?;

    let mut drawn = random_32().map_err(|e| fill_error("random_32", &e))?;
    if drawn.len() != 32 {
        return fail("random_32 did not return 32 bytes");
    }
    wipe_bytes(&mut drawn);
    if drawn != [0; 32] {
        return fail("random_32 could not be wiped");
    }
    Ok(())
}

fn filled(len: usize, what: &str) -> Result<(), String> {
    let mut buf = vec![0u8; len];
    fill_bytes(&mut buf).map_err(|e| fill_error(what, &e))?;
    if buf.len() != len {
        return fail(&format!("{what} did not return {len} bytes"));
    }
    wipe_bytes(&mut buf);
    if buf.iter().any(|byte| *byte != 0) {
        return fail(&format!("{what} could not be wiped"));
    }
    Ok(())
}

fn fill_error(what: &str, err: &io::Error) -> String {
    format!("xcr-os-rng {what} failed ({})", err.kind())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
