//! iOS secure storage: Keychain items that never leave this device, with Face ID / Touch ID
//! access control for the biometric unlock copy of the seed.
//!
//! - Device-only items use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: readable only by
//!   this app, only while the phone is unlocked, and excluded from backups and iCloud.
//! - Biometric items add `kSecAccessControlBiometryCurrentSet` on
//!   `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. Reading one makes iOS show Face ID or
//!   Touch ID itself (with the app's `NSFaceIDUsageDescription`); the app never sees the
//!   biometric. iOS deletes the item if the enrolled face or fingers change, or if the phone's
//!   passcode is removed.
//!
//! Keychain reads block until the user answers the prompt, so the wallet calls this only from
//! its worker thread.

use objc2_local_authentication::{LABiometryType, LAContext, LAPolicy};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::passwords::{
    AccessControlOptions, PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use xcr_mobile::core::{Biometric, Protection, SecureError, SecureStore};

const SERVICE: &str = "org.credits.mobile";

// Keychain status codes (`SecBase.h`).
const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_USER_CANCELED: i32 = -128;
const ERR_AUTH_FAILED: i32 = -25293;
const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;

pub struct Keychain;

fn options(name: &str) -> PasswordOptions {
    PasswordOptions::new_generic_password(SERVICE, name)
}

fn error(e: &security_framework::base::Error) -> SecureError {
    match e.code() {
        ERR_USER_CANCELED => SecureError::Cancelled,
        ERR_AUTH_FAILED => SecureError::Failed("Face ID or Touch ID didn't match.".into()),
        ERR_INTERACTION_NOT_ALLOWED => SecureError::Unavailable("Unlock your phone first.".into()),
        _ => SecureError::Failed(e.to_string()),
    }
}

impl SecureStore for Keychain {
    fn biometric(&self) -> Option<Biometric> {
        // SAFETY: `LAContext` may be created and queried on any thread. `canEvaluatePolicy`
        // must run first: `biometryType` is only set after it.
        #[allow(unsafe_code)]
        unsafe {
            let ctx = LAContext::new();
            ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .ok()?;
            match ctx.biometryType() {
                LABiometryType::FaceID => Some(Biometric::FaceId),
                LABiometryType::TouchID => Some(Biometric::TouchId),
                LABiometryType::OpticID => Some(Biometric::OpticId),
                _ => None,
            }
        }
    }

    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError> {
        let access = match protection {
            Protection::DeviceOnly => SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                0,
            ),
            Protection::Biometric => SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
                AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
            ),
        }
        .map_err(|e| {
            SecureError::Unavailable(format!("This phone can't protect it that way ({e})"))
        })?;
        // Delete first: updating a biometric item would ask for Face ID just to replace it.
        self.remove(name);
        let mut o = options(name);
        o.set_access_control(access);
        set_generic_password_options(secret, o).map_err(|e| error(&e))
    }

    fn get(&self, name: &str, _reason: &str) -> Result<Option<Vec<u8>>, SecureError> {
        match generic_password(options(name)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.code() == ERR_ITEM_NOT_FOUND => Ok(None),
            Err(e) => Err(error(&e)),
        }
    }

    fn remove(&self, name: &str) {
        let _ = delete_generic_password_options(options(name));
    }
}
