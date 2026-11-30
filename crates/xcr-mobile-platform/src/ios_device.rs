//! iOS device readings for phone mining.
//!
//! - **Charging and battery level:** `UIDevice` (battery monitoring), which UIKit allows only on
//!   the main thread, so the miner's thread reads it with `dispatch_sync_f` on the main queue.
//! - **Heat:** `NSProcessInfo.thermalState`; "serious" or worse counts as heat stress. iOS gives
//!   apps no battery temperature, so the heat state is the only heat reading here.
//! - **Network:** SystemConfiguration reachability for the default route: reachable and not
//!   over the cellular radio counts as unmetered. A personal hotspot joined over Wi-Fi looks
//!   unmetered too; iOS doesn't tell apps it is metered.

use std::ffi::c_void;

use objc2_foundation::{MainThreadMarker, NSProcessInfo, NSProcessInfoThermalState};
use objc2_ui_kit::{UIDevice, UIDeviceBatteryState};
use xcr_mobile::core::mining::{DeviceReading, DeviceSensors};

pub struct IosSensors;

impl DeviceSensors for IosSensors {
    fn read(&self) -> DeviceReading {
        let (charging, battery_percent) = battery_on_main_thread();
        DeviceReading {
            charging,
            unmetered_network: unmetered_network(),
            battery_percent,
            temperature_c: None,
            heat_stress: heat_stress(),
        }
    }
}

/// Reads charging state and battery level from `UIDevice` on the main thread.
fn battery_on_main_thread() -> (Option<bool>, Option<u8>) {
    if MainThreadMarker::new().is_some() {
        return read_battery();
    }
    let mut out: (Option<bool>, Option<u8>) = (None, None);
    extern "C" fn trampoline(ctx: *mut c_void) {
        // SAFETY: `ctx` is the `&mut` to `out` below, alive until `dispatch_sync_f` returns.
        #[allow(unsafe_code)]
        let out = unsafe { &mut *ctx.cast::<(Option<bool>, Option<u8>)>() };
        *out = read_battery();
    }
    // SAFETY: `_dispatch_main_q` is the main queue object libdispatch exports for
    // `dispatch_get_main_queue()`. `dispatch_sync_f` runs `trampoline` on it and returns only
    // once it has finished, so `out` outlives the call. This thread isn't the main thread
    // (checked above), so waiting on the main queue can't deadlock.
    #[allow(unsafe_code)]
    unsafe {
        dispatch_sync_f(
            std::ptr::addr_of!(_dispatch_main_q).cast_mut().cast(),
            std::ptr::addr_of_mut!(out).cast(),
            trampoline,
        );
    }
    out
}

fn read_battery() -> (Option<bool>, Option<u8>) {
    let Some(mtm) = MainThreadMarker::new() else {
        return (None, None);
    };
    let device = UIDevice::currentDevice(mtm);
    // SAFETY: plain property access on the current device, on the main thread.
    #[allow(unsafe_code)]
    let (state, level) = unsafe {
        device.setBatteryMonitoringEnabled(true);
        (device.batteryState(), device.batteryLevel())
    };
    let charging = match state {
        UIDeviceBatteryState::Charging | UIDeviceBatteryState::Full => Some(true),
        UIDeviceBatteryState::Unplugged => Some(false),
        _ => None,
    };
    // `batteryLevel` is 0.0 to 1.0, or -1.0 when unknown.
    let percent = (0.0..=1.0)
        .contains(&level)
        .then(|| (level * 100.0).round() as u8);
    (charging, percent)
}

fn heat_stress() -> Option<bool> {
    // SAFETY: `processInfo` and `thermalState` may be called from any thread.
    #[allow(unsafe_code)]
    let state = unsafe { NSProcessInfo::processInfo().thermalState() };
    Some(state.0 >= NSProcessInfoThermalState::Serious.0)
}

/// `sockaddr_in` for 0.0.0.0: reachability of the default route.
#[repr(C)]
struct SockaddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

const AF_INET: u8 = 2;
const FLAG_REACHABLE: u32 = 1 << 1;
const FLAG_IS_WWAN: u32 = 1 << 18;

fn unmetered_network() -> Option<bool> {
    let zero = SockaddrIn {
        sin_len: std::mem::size_of::<SockaddrIn>() as u8,
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: 0,
        sin_zero: [0; 8],
    };
    // SAFETY: `zero` is a valid `sockaddr_in`; the reachability object is released once read.
    #[allow(unsafe_code)]
    unsafe {
        let target = SCNetworkReachabilityCreateWithAddress(
            std::ptr::null(),
            std::ptr::addr_of!(zero).cast(),
        );
        if target.is_null() {
            return None;
        }
        let mut flags: u32 = 0;
        let ok = SCNetworkReachabilityGetFlags(target, &mut flags) != 0;
        CFRelease(target.cast_const());
        ok.then_some(flags & FLAG_REACHABLE != 0 && flags & FLAG_IS_WWAN == 0)
    }
}

#[allow(unsafe_code)]
#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_sync_f(queue: *mut c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

#[allow(unsafe_code)]
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCNetworkReachabilityCreateWithAddress(
        allocator: *const c_void,
        address: *const c_void,
    ) -> *mut c_void;
    fn SCNetworkReachabilityGetFlags(target: *mut c_void, flags: *mut u32) -> u8;
}

#[allow(unsafe_code)]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
}
