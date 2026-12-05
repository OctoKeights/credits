//! Compares a build's own message bytes with the pins compiled into it.

#[allow(dead_code)]
/// `pinned` is the file compiled into this build. `actual` is what this build just computed.
/// Both sides must list the same lines, in order. Returns how many lines agreed.
pub(crate) fn pinned_matches(name: &str, actual: &str, pinned: &str) -> Result<usize, String> {
    let pinned = pinned.replace("\r\n", "\n");
    let want: Vec<&str> = pinned.lines().collect();
    let got: Vec<&str> = actual.lines().collect();
    let mut mismatches = Vec::new();
    for i in 0..want.len().max(got.len()) {
        if want.get(i) != got.get(i) {
            mismatches.push(format!(
                "{name} line {}: expected {:?} got {:?}",
                i + 1,
                want.get(i),
                got.get(i)
            ));
            if mismatches.len() == 5 {
                break;
            }
        }
    }
    if !mismatches.is_empty() || want.len() != got.len() {
        return Err(format!(
            "{name}: {} pinned lines, {} from this binary\n{}",
            want.len(),
            got.len(),
            mismatches.join("\n")
        ));
    }
    Ok(want.len())
}

/// Every pinned RPC message and every pinned peer message. `(rpc lines, p2p lines)`.
#[allow(dead_code)]
pub fn check_pinned_messages() -> Result<(usize, usize), String> {
    Ok((
        crate::rpc::check_pinned_vectors()?,
        crate::p2p::check_pinned_vectors()?,
    ))
}
