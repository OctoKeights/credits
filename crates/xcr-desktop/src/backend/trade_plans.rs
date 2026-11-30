//! Command handlers for converting payments and bundles.
//!
//! The review screens quote everything first (`crate::converting_pay`); by the time a command
//! arrives here the user has seen and confirmed the exact limits being signed.

use xcr_cli::{cli_converting_payment_with_seed, cli_run_bundle_steps_with_seed};
use xcr_net::NodeRpcResponse;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};

use super::{
    CommandCtx, UserCommand, best_rpc_endpoint, mutate_state, random_salt16, read_state,
    refresh_exchange_snapshot, seed_rpc_endpoint, set_toast,
};

pub(super) fn handle_pay_converting(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        t_port,
        m_port,
        ..
    } = *ctx;
    let UserCommand::PayConverting {
        to,
        in_asset_id,
        in_ticker,
        max_in_units,
        out_asset_id,
        min_out,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
        return;
    };
    let snap = read_state(state);
    if Amount::from_bits(MIN_BASE_FEE_BITS) > snap.available_wallet_balance() {
        mutate_state(state, |st| {
            set_toast(
                st,
                "The network fee is paid in XCR, and none is available.",
                false,
            );
        });
        return;
    }
    let held = snap
        .exchange
        .assets
        .iter()
        .find(|a| a.asset_id == in_asset_id)
        .map_or(0, |a| a.owner_balance);
    if held < max_in_units {
        mutate_state(state, |st| {
            set_toast(
                st,
                format!("Not enough {in_ticker}: this payment can use up to {max_in_units}."),
                false,
            );
        });
        return;
    }
    let (addr, mode) = (snap.pocket_address, snap.active_mode);
    let ep = seed_rpc_endpoint(mode);
    let res = cli_converting_payment_with_seed(
        &seed,
        &to,
        in_asset_id,
        max_in_units,
        out_asset_id,
        min_out,
        random_salt16("XCR.DESKTOP.CONVERTING_PAY.V1"),
        ep,
    );
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Paid {to}: {message}"), true)
            });
            refresh_exchange_snapshot(
                addr,
                best_rpc_endpoint(mode, t_port, m_port),
                ep,
                state,
                None,
            );
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => mutate_state(state, |st| {
            set_toast(
                st,
                format!("Payment not made, nothing was spent: {message}"),
                false,
            );
        }),
        Ok(other) => mutate_state(state, |st| {
            set_toast(st, format!("Unexpected reply: {other:?}"), false);
        }),
        Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
    }
}

pub(super) fn handle_run_bundle(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        t_port,
        m_port,
        ..
    } = *ctx;
    let UserCommand::RunBundle {
        steps,
        max_xcr_debit,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| set_toast(st, "Unlock wallet first.", false));
        return;
    };
    // Re-check against the latest balances: the review may have been open a while.
    let snap = read_state(state);
    let held: Vec<_> = snap
        .exchange
        .assets
        .iter()
        .map(|a| (a.asset_id, a.owner_balance))
        .collect();
    if let Err(p) = xcr_sdk::check_bundle(
        &steps,
        Amount::from_bits(MIN_BASE_FEE_BITS),
        snap.available_wallet_balance(),
        &held,
    ) {
        mutate_state(state, |st| {
            set_toast(st, format!("Bundle not sent: {p}."), false)
        });
        return;
    }
    let (addr, mode) = (snap.pocket_address, snap.active_mode);
    let ep = seed_rpc_endpoint(mode);
    let n = steps.len();
    let res = cli_run_bundle_steps_with_seed(
        &seed,
        &steps,
        max_xcr_debit,
        random_salt16("XCR.DESKTOP.BUNDLE.V1"),
        ep,
    );
    match res {
        Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
            mutate_state(state, |st| {
                set_toast(st, format!("📦 Bundle done: all {n} steps happened."), true)
            });
            refresh_exchange_snapshot(
                addr,
                best_rpc_endpoint(mode, t_port, m_port),
                ep,
                state,
                None,
            );
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => mutate_state(state, |st| {
            set_toast(
                st,
                format!("Bundle not run, nothing was spent: {message}"),
                false,
            );
        }),
        Ok(other) => mutate_state(state, |st| {
            set_toast(st, format!("Unexpected reply: {other:?}"), false);
        }),
        Err(e) => mutate_state(state, |st| set_toast(st, format!("{e}"), false)),
    }
}
