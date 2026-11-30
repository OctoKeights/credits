//! Deeds, endorsements and the deposit filter in Credits Mobile: commands reach the shared
//! panel logic (`xcr_cli::ownership_panel`, tested against a real daemon in `xcr-cli`), and the
//! Wallet tab draws them. Offline.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use xcr_cli::ownership_panel::OwnershipCommand;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Command, Controller, MemoryStore, SecureStore, Snapshot};
use xcr_mobile::ui::{MobileApp, Tab};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-ownership-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ownership_commands_need_an_unlocked_wallet() {
    let dir = temp_dir("locked");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::Ownership(OwnershipCommand::Refresh));
    let s = wait(&ctrl, "refusal", |s| s.toast.is_some());
    let msg = s.toast.as_ref().map(|t| t.0.clone()).unwrap_or_default();
    assert!(msg.contains("Unlock"), "{msg}");
    assert!(!s.ownership.busy);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wallet_and_settings_draw_deeds_endorsements_and_the_filter() {
    for (appearance, tab) in [
        (Appearance::Light, Tab::Wallet),
        (Appearance::Dark, Tab::Wallet),
        (Appearance::Light, Tab::Settings),
    ] {
        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
        app.set_tab(tab);
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 3000.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.run();
    }
}
