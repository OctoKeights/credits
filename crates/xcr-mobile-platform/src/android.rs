//! Android: NativeActivity entry point, app-private storage, insets, the clipboard and the
//! Keystore.

use std::path::PathBuf;

use jni::JavaVM;
use jni::objects::{JObject, JValue};
use winit::event_loop::EventLoop;
use winit::platform::android::EventLoopBuilderExtAndroid;
use winit::platform::android::WindowExtAndroid;
use winit::platform::android::activity::AndroidApp;
use winit::window::Window;
use xcr_mobile::runner::Wake;
use xcr_mobile::{Insets, Platform};

struct Android {
    app: AndroidApp,
}

impl Platform for Android {
    fn data_dir(&self) -> PathBuf {
        // `getFilesDir()`: private to this app and removed on uninstall.
        self.app
            .internal_data_path()
            .unwrap_or_else(|| PathBuf::from("/data/local/tmp/credits"))
    }

    fn safe_area(&self, window: &Window) -> Insets {
        // The content rect is the part of the screen not covered by the status and
        // navigation bars, in physical pixels.
        let r = window.content_rect();
        let size = window.inner_size();
        if r.right <= r.left || r.bottom <= r.top {
            return Insets::default();
        }
        let s = window.scale_factor() as f32;
        Insets {
            top: r.top.max(0) as f32 / s,
            left: r.left.max(0) as f32 / s,
            right: (size.width as i32 - r.right).max(0) as f32 / s,
            bottom: (size.height as i32 - r.bottom).max(0) as f32 / s,
        }
    }

    fn set_clipboard(&self, text: &str) {
        if let Err(e) = set_clipboard(&self.app, text) {
            log::warn!("clipboard: {e}");
        }
    }

    fn get_clipboard(&self) -> Option<String> {
        get_clipboard(&self.app)
            .inspect_err(|e| log::warn!("clipboard: {e}"))
            .ok()
            .flatten()
    }

    fn backends(&self) -> xcr_mobile::runner::Backends {
        // Vulkan where it works, GLES on older or quirky drivers.
        xcr_mobile::runner::Backends::VULKAN | xcr_mobile::runner::Backends::GL
    }

    fn camera(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::Camera>> {
        Some(std::sync::Arc::new(
            crate::android_camera::AndroidCamera::new(self.app.clone()),
        ))
    }

    fn secure_store(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::SecureStore>> {
        Some(std::sync::Arc::new(crate::android_keystore::Keystore::new(
            self.app.clone(),
            self.data_dir(),
        )))
    }

    fn device_sensors(
        &self,
    ) -> Option<std::sync::Arc<dyn xcr_mobile::core::mining::DeviceSensors>> {
        Some(std::sync::Arc::new(
            crate::android_device::AndroidSensors::new(self.app.clone()),
        ))
    }
}

/// `ClipboardManager.getPrimaryClip().getItemAt(0).coerceToText(activity).toString()`.
fn get_clipboard(app: &AndroidApp) -> jni::errors::Result<Option<String>> {
    // SAFETY: as in `set_clipboard`: the live `JavaVM*` and the Activity's global reference.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }?;
    let mut env = vm.attach_current_thread()?;
    #[allow(unsafe_code)]
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };

    let result = (|| {
        let name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let clip = env
            .call_method(
                &manager,
                "getPrimaryClip",
                "()Landroid/content/ClipData;",
                &[],
            )?
            .l()?;
        if clip.is_null() {
            return Ok(None);
        }
        if env.call_method(&clip, "getItemCount", "()I", &[])?.i()? < 1 {
            return Ok(None);
        }
        let item = env
            .call_method(
                &clip,
                "getItemAt",
                "(I)Landroid/content/ClipData$Item;",
                &[JValue::Int(0)],
            )?
            .l()?;
        let text = env
            .call_method(
                &item,
                "coerceToText",
                "(Landroid/content/Context;)Ljava/lang/CharSequence;",
                &[JValue::Object(&activity)],
            )?
            .l()?;
        if text.is_null() {
            return Ok(None);
        }
        let s = env
            .call_method(&text, "toString", "()Ljava/lang/String;", &[])?
            .l()?;
        let s: String = env.get_string(&s.into())?.into();
        Ok(Some(s))
    })();
    if result.is_err() && env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    result
}

/// `ClipboardManager.setPrimaryClip(ClipData.newPlainText("Credits", text))`.
fn set_clipboard(app: &AndroidApp, text: &str) -> jni::errors::Result<()> {
    // SAFETY: `vm_as_ptr` is the process's live `JavaVM*`, valid for the life of the app.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }?;
    let mut env = vm.attach_current_thread()?;
    // SAFETY: `activity_as_ptr` is a global reference to the Activity that android-activity
    // keeps alive. `JObject` doesn't delete references on drop, so we never free it.
    #[allow(unsafe_code)]
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };

    let result = (|| {
        let name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let label = env.new_string("Credits")?;
        let value = env.new_string(text)?;
        let clip = env
            .call_static_method(
                "android/content/ClipData",
                "newPlainText",
                "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;",
                &[JValue::Object(&label), JValue::Object(&value)],
            )?
            .l()?;
        env.call_method(
            &manager,
            "setPrimaryClip",
            "(Landroid/content/ClipData;)V",
            &[JValue::Object(&clip)],
        )?;
        Ok(())
    })();
    if result.is_err() && env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    result
}

/// Called by android-activity on its own thread once the NativeActivity starts.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
fn android_main(app: AndroidApp) {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Info)
            .with_tag("credits"),
    );
    let event_loop = EventLoop::<Wake>::with_user_event()
        .with_android_app(app.clone())
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Android { app });
}
