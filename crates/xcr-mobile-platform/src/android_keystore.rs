//! Android secure storage: an AES-256-GCM key in the Android Keystore wraps each secret, and
//! the wrapped bytes live in app-private files.
//!
//! The key is generated inside the Keystore (the TEE, or StrongBox where the phone has one) and
//! can't be exported, so a copy of the files is useless off this phone. Reinstalling the app
//! deletes both.
//!
//! **Biometric unlock isn't offered on Android yet.** It needs `BiometricPrompt`, whose result
//! arrives through `BiometricPrompt.AuthenticationCallback`, an abstract Java class. JNI can't
//! subclass it, and this NativeActivity app ships no Java code. Adding it means a small
//! Kotlin/Java shim (a `GameActivity`, or a dex built with Gradle) that calls back into Rust;
//! `biometric()` returns `None` until then, so the setting simply doesn't appear.

use std::fs;
use std::path::PathBuf;

use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{JByteArray, JObject, JValue};
use winit::platform::android::activity::AndroidApp;
use xcr_mobile::core::{Biometric, Protection, SecureError, SecureStore};

const KEY_ALIAS: &str = "credits-secure-store";
const GCM_IV_LEN: usize = 12;
const GCM_TAG_BITS: i32 = 128;
// `Cipher.ENCRYPT_MODE`, `Cipher.DECRYPT_MODE`, `KeyProperties.PURPOSE_ENCRYPT | PURPOSE_DECRYPT`.
const ENCRYPT_MODE: i32 = 1;
const DECRYPT_MODE: i32 = 2;
const PURPOSE_ENCRYPT_DECRYPT: i32 = 3;

pub struct Keystore {
    app: AndroidApp,
    dir: PathBuf,
}

impl Keystore {
    pub fn new(app: AndroidApp, data_dir: PathBuf) -> Self {
        Self {
            app,
            dir: data_dir.join("secure"),
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{safe}.bin"))
    }

    /// Runs `f` with a JNI env attached to this thread, turning Java exceptions into errors.
    fn with_env<R>(
        &self,
        f: impl FnOnce(&mut JNIEnv<'_>) -> jni::errors::Result<R>,
    ) -> Result<R, SecureError> {
        // SAFETY: `vm_as_ptr` is the process's live `JavaVM*`, valid for the life of the app.
        #[allow(unsafe_code)]
        let vm = unsafe { JavaVM::from_raw(self.app.vm_as_ptr().cast()) }
            .map_err(|e| SecureError::Failed(e.to_string()))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| SecureError::Failed(e.to_string()))?;
        let out = f(&mut env);
        if out.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
        out.map_err(|e| SecureError::Failed(format!("Android Keystore: {e}")))
    }
}

/// The wrapping key, generated in the Keystore the first time.
fn secret_key<'a>(env: &mut JNIEnv<'a>) -> jni::errors::Result<JObject<'a>> {
    let provider = env.new_string("AndroidKeyStore")?;
    let alias = env.new_string(KEY_ALIAS)?;
    let ks = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &ks,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&JObject::null())],
    )?;
    let exists = env
        .call_method(
            &ks,
            "containsAlias",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&alias)],
        )?
        .z()?;
    if !exists {
        let builder_cls = "android/security/keystore/KeyGenParameterSpec$Builder";
        let builder_sig = "Landroid/security/keystore/KeyGenParameterSpec$Builder;";
        let builder = env.new_object(
            builder_cls,
            "(Ljava/lang/String;I)V",
            &[JValue::Object(&alias), JValue::Int(PURPOSE_ENCRYPT_DECRYPT)],
        )?;
        let gcm = env.new_string("GCM")?;
        let modes = env.new_object_array(1, "java/lang/String", &gcm)?;
        env.call_method(
            &builder,
            "setBlockModes",
            format!("([Ljava/lang/String;){builder_sig}"),
            &[JValue::Object(&modes)],
        )?;
        let none = env.new_string("NoPadding")?;
        let paddings = env.new_object_array(1, "java/lang/String", &none)?;
        env.call_method(
            &builder,
            "setEncryptionPaddings",
            format!("([Ljava/lang/String;){builder_sig}"),
            &[JValue::Object(&paddings)],
        )?;
        env.call_method(
            &builder,
            "setKeySize",
            format!("(I){builder_sig}"),
            &[JValue::Int(256)],
        )?;
        let spec = env
            .call_method(
                &builder,
                "build",
                "()Landroid/security/keystore/KeyGenParameterSpec;",
                &[],
            )?
            .l()?;
        let aes = env.new_string("AES")?;
        let kg = env
            .call_static_method(
                "javax/crypto/KeyGenerator",
                "getInstance",
                "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
                &[JValue::Object(&aes), JValue::Object(&provider)],
            )?
            .l()?;
        env.call_method(
            &kg,
            "init",
            "(Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[JValue::Object(&spec)],
        )?;
        env.call_method(&kg, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?;
    }
    env.call_method(
        &ks,
        "getKey",
        "(Ljava/lang/String;[C)Ljava/security/Key;",
        &[JValue::Object(&alias), JValue::Object(&JObject::null())],
    )?
    .l()
}

fn cipher<'a>(env: &mut JNIEnv<'a>) -> jni::errors::Result<JObject<'a>> {
    let transformation = env.new_string("AES/GCM/NoPadding")?;
    env.call_static_method(
        "javax/crypto/Cipher",
        "getInstance",
        "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
        &[JValue::Object(&transformation)],
    )?
    .l()
}

/// `iv || ciphertext+tag`, with a fresh IV chosen by the Keystore.
fn seal(env: &mut JNIEnv<'_>, plain: &[u8]) -> jni::errors::Result<Vec<u8>> {
    let key = secret_key(env)?;
    let c = cipher(env)?;
    env.call_method(
        &c,
        "init",
        "(ILjava/security/Key;)V",
        &[JValue::Int(ENCRYPT_MODE), JValue::Object(&key)],
    )?;
    let iv = JByteArray::from(env.call_method(&c, "getIV", "()[B", &[])?.l()?);
    let input = env.byte_array_from_slice(plain)?;
    let ct = JByteArray::from(
        env.call_method(&c, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?,
    );
    let mut out = env.convert_byte_array(&iv)?;
    out.extend(env.convert_byte_array(&ct)?);
    Ok(out)
}

fn open(env: &mut JNIEnv<'_>, sealed: &[u8]) -> jni::errors::Result<Vec<u8>> {
    let key = secret_key(env)?;
    let c = cipher(env)?;
    let iv = env.byte_array_from_slice(&sealed[..GCM_IV_LEN])?;
    let spec = env.new_object(
        "javax/crypto/spec/GCMParameterSpec",
        "(I[B)V",
        &[JValue::Int(GCM_TAG_BITS), JValue::Object(&iv)],
    )?;
    env.call_method(
        &c,
        "init",
        "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[
            JValue::Int(DECRYPT_MODE),
            JValue::Object(&key),
            JValue::Object(&spec),
        ],
    )?;
    let input = env.byte_array_from_slice(&sealed[GCM_IV_LEN..])?;
    let plain = JByteArray::from(
        env.call_method(&c, "doFinal", "([B)[B", &[JValue::Object(&input)])?
            .l()?,
    );
    env.convert_byte_array(&plain)
}

impl SecureStore for Keystore {
    fn biometric(&self) -> Option<Biometric> {
        // See the module docs: needs a Java BiometricPrompt callback this app doesn't ship.
        None
    }

    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError> {
        if protection == Protection::Biometric {
            return Err(SecureError::Unavailable(
                "Biometric unlock isn't available on Android yet.".into(),
            ));
        }
        let sealed = self.with_env(|env| seal(env, secret))?;
        fs::create_dir_all(&self.dir).map_err(|e| SecureError::Failed(e.to_string()))?;
        let path = self.file(name);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &sealed)
            .and_then(|()| fs::rename(&tmp, &path))
            .map_err(|e| SecureError::Failed(e.to_string()))
    }

    fn get(&self, name: &str, _reason: &str) -> Result<Option<Vec<u8>>, SecureError> {
        let Ok(sealed) = fs::read(self.file(name)) else {
            return Ok(None);
        };
        if sealed.len() <= GCM_IV_LEN {
            return Err(SecureError::Failed("Stored secret is damaged.".into()));
        }
        self.with_env(|env| open(env, &sealed)).map(Some)
    }

    fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.file(name));
    }
}
