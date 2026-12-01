//! Android device readings for phone mining: charging, battery level and temperature (the
//! sticky `ACTION_BATTERY_CHANGED` broadcast), whether the network is unmetered
//! (`ConnectivityManager`, needs `ACCESS_NETWORK_STATE`) and the system's heat state
//! (`PowerManager.getCurrentThermalStatus`, Android 10 and later).
//!
//! Each reading is taken on its own: one that fails is reported as unknown, and the miner
//! doesn't run without it.

use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{JObject, JValue};
use winit::platform::android::activity::AndroidApp;
use xcr_mobile::core::mining::{DeviceReading, DeviceSensors};

pub struct AndroidSensors {
    app: AndroidApp,
}

impl AndroidSensors {
    pub fn new(app: AndroidApp) -> Self {
        Self { app }
    }
}

impl DeviceSensors for AndroidSensors {
    fn read(&self) -> DeviceReading {
        read(&self.app).unwrap_or_else(|e| {
            log::warn!("device readings: {e}");
            DeviceReading::default()
        })
    }
}

/// Runs `f`, clearing any pending Java exception if it fails, so one failed reading doesn't
/// break the next call.
fn guarded<T>(
    env: &mut JNIEnv<'_>,
    f: impl FnOnce(&mut JNIEnv<'_>) -> jni::errors::Result<T>,
) -> Option<T> {
    let r = f(env);
    if r.is_err() && env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    r.ok()
}

fn read(app: &AndroidApp) -> jni::errors::Result<DeviceReading> {
    // SAFETY: `vm_as_ptr` is the process's live `JavaVM*`, valid for the life of the app.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }?;
    let mut env = vm.attach_current_thread()?;
    // SAFETY: `activity_as_ptr` is a global reference to the Activity that android-activity
    // keeps alive. `JObject` doesn't delete references on drop, so we never free it.
    #[allow(unsafe_code)]
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };

    let mut reading = DeviceReading::default();

    // Battery: `registerReceiver(null, IntentFilter(ACTION_BATTERY_CHANGED))` returns the last
    // sticky battery broadcast without registering anything.
    let battery = guarded(&mut env, |env| {
        let action = env.new_string("android.intent.action.BATTERY_CHANGED")?;
        let filter = env.new_object(
            "android/content/IntentFilter",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&action)],
        )?;
        let intent = env
            .call_method(
                &activity,
                "registerReceiver",
                "(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;)Landroid/content/Intent;",
                &[JValue::Object(&JObject::null()), JValue::Object(&filter)],
            )?
            .l()?;
        if intent.is_null() {
            return Ok(None);
        }
        let mut extra = |name: &str, default: i32| -> jni::errors::Result<i32> {
            let key = env.new_string(name)?;
            env.call_method(
                &intent,
                "getIntExtra",
                "(Ljava/lang/String;I)I",
                &[JValue::Object(&key), JValue::Int(default)],
            )?
            .i()
        };
        // `EXTRA_PLUGGED`: 0 on battery, otherwise the power source (AC, USB, wireless, dock).
        let plugged = extra("plugged", -1)?;
        let level = extra("level", -1)?;
        let scale = extra("scale", -1)?;
        // `EXTRA_TEMPERATURE`, in tenths of a degree Celsius.
        let tenths = extra("temperature", i32::MIN)?;
        Ok(Some((plugged, level, scale, tenths)))
    })
    .flatten();
    if let Some((plugged, level, scale, tenths)) = battery {
        reading.charging = (plugged >= 0).then_some(plugged > 0);
        reading.battery_percent = (level >= 0 && scale > 0)
            .then(|| ((i64::from(level) * 100) / i64::from(scale)).clamp(0, 100) as u8);
        reading.temperature_c = (tenths != i32::MIN).then(|| tenths as f32 / 10.0);
    }

    // Network: unmetered (Wi-Fi, Ethernet) means `NET_CAPABILITY_NOT_METERED` (11).
    reading.unmetered_network = guarded(&mut env, |env| {
        let name = env.new_string("connectivity")?;
        let cm = env
            .call_method(
                &activity,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let network = env
            .call_method(&cm, "getActiveNetwork", "()Landroid/net/Network;", &[])?
            .l()?;
        if network.is_null() {
            return Ok(false);
        }
        let caps = env
            .call_method(
                &cm,
                "getNetworkCapabilities",
                "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                &[JValue::Object(&network)],
            )?
            .l()?;
        if caps.is_null() {
            return Ok(false);
        }
        env.call_method(&caps, "hasCapability", "(I)Z", &[JValue::Int(11)])?
            .z()
    });

    // Heat: `THERMAL_STATUS_MODERATE` (2) or worse means the system is already slowing down.
    // The method exists from Android 10; on older phones the battery temperature alone is used.
    reading.heat_stress = guarded(&mut env, |env| {
        let name = env.new_string("power")?;
        let pm = env
            .call_method(
                &activity,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let status = env
            .call_method(&pm, "getCurrentThermalStatus", "()I", &[])?
            .i()?;
        Ok(status >= 2)
    });

    Ok(reading)
}
