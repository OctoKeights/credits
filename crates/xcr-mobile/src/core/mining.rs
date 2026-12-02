//! **Phone mining: when it may run.** Pure rules and types; the platform supplies the readings
//! ([`DeviceSensors`]) and the controller runs the miner (`xcr_cli::phone_mining`).
//!
//! A phone mines earn-only work: the same work and reward per hash as a computer, but it is
//! never drawn to vote on payments, because a phone can't stay online as a node. It mines only
//! when every condition the user set holds, and stops at once when one doesn't:
//!
//! - plugged in and charging (or full while plugged in);
//! - on Wi-Fi or another unmetered network, unless the user allowed mobile data;
//! - battery at or above the user's level;
//! - battery temperature at or below the user's limit, and the system not reporting heat stress;
//! - no heavy screen open (the camera, for instance).
//!
//! A reading the platform can't give counts as "no": the miner fails safe rather than guess.
//! The one exception is temperature on phones that report the system's heat state but no
//! temperature (iOS): the heat state alone is used there.

/// What the platform can tell about the device right now. `None` means it can't tell.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DeviceReading {
    /// Plugged in and charging, or full while plugged in.
    pub charging: Option<bool>,
    /// On Wi-Fi or another network that isn't metered.
    pub unmetered_network: Option<bool>,
    /// Battery level, 0 to 100.
    pub battery_percent: Option<u8>,
    /// Battery temperature in °C.
    pub temperature_c: Option<f32>,
    /// The system reports the device is hot enough to slow down (Android "moderate" thermal
    /// status or worse, iOS "serious" or worse).
    pub heat_stress: Option<bool>,
}

/// The platform's view of the device. Implemented per platform (Android, iOS, the preview).
pub trait DeviceSensors: Send + Sync {
    fn read(&self) -> DeviceReading;
}

/// Fixed readings: for the desktop preview and for tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixedSensors(pub DeviceReading);

impl DeviceSensors for FixedSensors {
    fn read(&self) -> DeviceReading {
        self.0
    }
}

impl FixedSensors {
    /// Readings for the desktop preview: a phone on its charger, on Wi-Fi, 95% charged and
    /// 30 °C, changed by `spec`, a comma-separated list such as
    /// `charging=0,wifi=1,battery=70,temp=36,heat=0`. A `?` value means "can't tell".
    pub fn from_spec(spec: &str) -> Self {
        let mut r = DeviceReading {
            charging: Some(true),
            unmetered_network: Some(true),
            battery_percent: Some(95),
            temperature_c: Some(30.0),
            heat_stress: Some(false),
        };
        let flag = |v: &str| (v != "?").then_some(v == "1" || v == "true");
        for part in spec.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "charging" => r.charging = flag(v),
                "wifi" => r.unmetered_network = flag(v),
                "heat" => r.heat_stress = flag(v),
                "battery" => r.battery_percent = v.parse::<u8>().ok().map(|p| p.min(100)),
                "temp" => r.temperature_c = v.parse::<f32>().ok(),
                _ => {}
            }
        }
        Self(r)
    }
}

/// How hard the phone works while mining.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Intensity {
    /// One thread, half the time: cool and gentle.
    #[default]
    Gentle,
    /// Two threads, all the time the conditions allow.
    Full,
}

impl Intensity {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Gentle => "gentle",
            Self::Full => "full",
        }
    }

    pub fn from_code(s: &str) -> Self {
        if s == "full" {
            Self::Full
        } else {
            Self::Gentle
        }
    }

    pub const fn settings(self) -> xcr_cli::phone_mining::MinerSettings {
        match self {
            Self::Gentle => xcr_cli::phone_mining::MinerSettings::GENTLE,
            Self::Full => xcr_cli::phone_mining::MinerSettings::FULL,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Gentle => "Gentle: one core, half the time",
            Self::Full => "Full: two cores, all the time",
        }
    }
}

/// The user's choices. Off until the user turns it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiningPrefs {
    pub enabled: bool,
    pub allow_mobile_data: bool,
    /// Mine only at or above this battery level.
    pub min_battery_percent: u8,
    /// Stop above this battery temperature, in °C.
    pub max_temperature_c: u8,
    pub intensity: Intensity,
}

impl Default for MiningPrefs {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_mobile_data: false,
            min_battery_percent: 80,
            max_temperature_c: 38,
            intensity: Intensity::Gentle,
        }
    }
}

impl MiningPrefs {
    /// Lowest and highest temperature limit the app offers, in °C. Lithium cells age fastest
    /// when charged hot, so the ceiling is kept well below where phones throttle.
    pub const TEMPERATURE_RANGE: (u8, u8) = (30, 42);
    /// Lowest battery level the app offers, so mining never competes with charging an empty
    /// phone.
    pub const MIN_BATTERY_FLOOR: u8 = 50;

    /// Keeps the values inside what the app offers.
    pub fn clamped(self) -> Self {
        Self {
            min_battery_percent: self.min_battery_percent.clamp(Self::MIN_BATTERY_FLOOR, 100),
            max_temperature_c: self
                .max_temperature_c
                .clamp(Self::TEMPERATURE_RANGE.0, Self::TEMPERATURE_RANGE.1),
            ..self
        }
    }
}

/// Why the miner isn't working right now.
#[derive(Clone, Debug, PartialEq)]
pub enum PauseReason {
    TurnedOff,
    WalletLocked,
    /// The app is in the background, so PoNC mining pauses immediately to prevent heat and OS kills.
    Backgrounded,
    NotCharging,
    NotOnWifi,
    BatteryBelow {
        have: u8,
        need: u8,
    },
    TooHot {
        have: f32,
        limit: u8,
    },
    HeatStress,
    BusyScreen,
    /// The platform couldn't give this reading, so the miner doesn't guess.
    Unknown(&'static str),
}

impl PauseReason {
    /// A short explanation for the Earn screen.
    pub fn explain(&self) -> String {
        match self {
            Self::TurnedOff => "Phone mining is off".into(),
            Self::WalletLocked => "Unlock your wallet to mine".into(),
            Self::Backgrounded => "Paused while Credits is in the background".into(),
            Self::NotCharging => "Waiting for the charger".into(),
            Self::NotOnWifi => "Waiting for Wi-Fi".into(),
            Self::BatteryBelow { have, need } => {
                format!("Charging first: battery {have}%, mining starts at {need}%")
            }
            Self::TooHot { have, limit } => {
                format!("Cooling down: battery {have:.0} °C, limit {limit} °C")
            }
            Self::HeatStress => "Cooling down: the phone reports it's warm".into(),
            Self::BusyScreen => "Paused while the camera is open".into(),
            Self::Unknown(what) => format!("Paused: this phone doesn't report its {what}"),
        }
    }
}

/// Whether to mine now.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Run,
    Pause(PauseReason),
}

/// Decides whether the miner may work, including app foreground lifecycle state.
pub fn decide_for_lifecycle(
    prefs: &MiningPrefs,
    reading: &DeviceReading,
    busy_screen: bool,
    foreground: bool,
) -> Decision {
    if !prefs.enabled {
        return Decision::Pause(PauseReason::TurnedOff);
    }
    if !foreground {
        return Decision::Pause(PauseReason::Backgrounded);
    }
    decide(prefs, reading, busy_screen)
}

/// Decides whether the miner may work, given the user's choices and what the device reports.
pub fn decide(prefs: &MiningPrefs, reading: &DeviceReading, busy_screen: bool) -> Decision {
    use PauseReason as P;
    let prefs = prefs.clamped();
    if !prefs.enabled {
        return Decision::Pause(P::TurnedOff);
    }
    match reading.charging {
        Some(true) => {}
        Some(false) => return Decision::Pause(P::NotCharging),
        None => return Decision::Pause(P::Unknown("charging state")),
    }
    if !prefs.allow_mobile_data {
        match reading.unmetered_network {
            Some(true) => {}
            Some(false) => return Decision::Pause(P::NotOnWifi),
            None => return Decision::Pause(P::Unknown("network type")),
        }
    }
    match reading.battery_percent {
        Some(p) if p >= prefs.min_battery_percent => {}
        Some(p) => {
            return Decision::Pause(P::BatteryBelow {
                have: p,
                need: prefs.min_battery_percent,
            });
        }
        None => return Decision::Pause(P::Unknown("battery level")),
    }
    if reading.heat_stress == Some(true) {
        return Decision::Pause(P::HeatStress);
    }
    match (reading.temperature_c, reading.heat_stress) {
        (Some(t), _) if t > f32::from(prefs.max_temperature_c) => {
            return Decision::Pause(P::TooHot {
                have: t,
                limit: prefs.max_temperature_c,
            });
        }
        (Some(_), _) | (None, Some(false)) => {}
        (None, None) => return Decision::Pause(P::Unknown("temperature")),
        (None, Some(true)) => unreachable!("handled above"),
    }
    if busy_screen {
        return Decision::Pause(P::BusyScreen);
    }
    Decision::Run
}

/// What the Earn screen shows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MiningView {
    pub prefs: MiningPrefs,
    /// `None` until the miner has run its first check.
    pub decision: Option<Decision>,
    pub reading: DeviceReading,
    /// Shares the network accepted since midnight UTC.
    pub shares_today: u64,
    /// Hashes per second over the last check interval, while working.
    pub hashes_per_sec: f32,
    /// The epoch being worked on.
    pub epoch: Option<u64>,
    /// The last message from the network (a share accepted, or why not).
    pub last_message: String,
    /// False when the platform gives no readings at all (the miner can't run here).
    pub supported: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> DeviceReading {
        DeviceReading {
            charging: Some(true),
            unmetered_network: Some(true),
            battery_percent: Some(95),
            temperature_c: Some(31.0),
            heat_stress: Some(false),
        }
    }

    fn on() -> MiningPrefs {
        MiningPrefs {
            enabled: true,
            ..MiningPrefs::default()
        }
    }

    #[test]
    fn mines_only_when_every_condition_holds() {
        assert_eq!(decide(&on(), &good(), false), Decision::Run);
        assert_eq!(
            decide(&MiningPrefs::default(), &good(), false),
            Decision::Pause(PauseReason::TurnedOff)
        );
        let unplugged = DeviceReading {
            charging: Some(false),
            ..good()
        };
        assert_eq!(
            decide(&on(), &unplugged, false),
            Decision::Pause(PauseReason::NotCharging)
        );
        let cellular = DeviceReading {
            unmetered_network: Some(false),
            ..good()
        };
        assert_eq!(
            decide(&on(), &cellular, false),
            Decision::Pause(PauseReason::NotOnWifi)
        );
        // Mobile data is allowed only when the user says so.
        let data_ok = MiningPrefs {
            allow_mobile_data: true,
            ..on()
        };
        assert_eq!(decide(&data_ok, &cellular, false), Decision::Run);
        let low = DeviceReading {
            battery_percent: Some(60),
            ..good()
        };
        assert_eq!(
            decide(&on(), &low, false),
            Decision::Pause(PauseReason::BatteryBelow { have: 60, need: 80 })
        );
        let hot = DeviceReading {
            temperature_c: Some(39.5),
            ..good()
        };
        assert!(matches!(
            decide(&on(), &hot, false),
            Decision::Pause(PauseReason::TooHot { limit: 38, .. })
        ));
        let stressed = DeviceReading {
            heat_stress: Some(true),
            ..good()
        };
        assert_eq!(
            decide(&on(), &stressed, false),
            Decision::Pause(PauseReason::HeatStress)
        );
        assert_eq!(
            decide(&on(), &good(), true),
            Decision::Pause(PauseReason::BusyScreen)
        );
    }

    #[test]
    fn a_missing_reading_means_no_mining() {
        for (reading, what) in [
            (
                DeviceReading {
                    charging: None,
                    ..good()
                },
                "charging state",
            ),
            (
                DeviceReading {
                    unmetered_network: None,
                    ..good()
                },
                "network type",
            ),
            (
                DeviceReading {
                    battery_percent: None,
                    ..good()
                },
                "battery level",
            ),
            (
                DeviceReading {
                    temperature_c: None,
                    heat_stress: None,
                    ..good()
                },
                "temperature",
            ),
            (DeviceReading::default(), "charging state"),
        ] {
            assert_eq!(
                decide(&on(), &reading, false),
                Decision::Pause(PauseReason::Unknown(what))
            );
        }
        // A phone that reports its heat state but no temperature (iOS) can still mine.
        let heat_state_only = DeviceReading {
            temperature_c: None,
            heat_stress: Some(false),
            ..good()
        };
        assert_eq!(decide(&on(), &heat_state_only, false), Decision::Run);
    }

    #[test]
    fn preview_readings_come_from_a_spec() {
        assert_eq!(
            decide(&on(), &FixedSensors::from_spec("").read(), false),
            Decision::Run
        );
        let r = FixedSensors::from_spec("charging=0, wifi=?, battery=70, temp=36.5, heat=1").0;
        assert_eq!(r.charging, Some(false));
        assert_eq!(r.unmetered_network, None);
        assert_eq!(r.battery_percent, Some(70));
        assert_eq!(r.temperature_c, Some(36.5));
        assert_eq!(r.heat_stress, Some(true));
        assert_eq!(
            FixedSensors::from_spec("battery=250").0.battery_percent,
            Some(100)
        );
    }

    #[test]
    fn limits_stay_inside_what_the_app_offers() {
        let wild = MiningPrefs {
            enabled: true,
            min_battery_percent: 5,
            max_temperature_c: 70,
            ..MiningPrefs::default()
        };
        let c = wild.clamped();
        assert_eq!(c.min_battery_percent, MiningPrefs::MIN_BATTERY_FLOOR);
        assert_eq!(c.max_temperature_c, MiningPrefs::TEMPERATURE_RANGE.1);
        // The clamp applies when deciding too: 45 °C is too hot even if the user set 70.
        let warm = DeviceReading {
            temperature_c: Some(45.0),
            ..good()
        };
        assert!(matches!(
            decide(&wild, &warm, false),
            Decision::Pause(PauseReason::TooHot { limit: 42, .. })
        ));
        assert_eq!(
            Intensity::from_code(Intensity::Full.code()),
            Intensity::Full
        );
        assert_eq!(Intensity::from_code("anything"), Intensity::Gentle);
    }

    #[test]
    fn backgrounding_pauses_ponc_mining_and_foreground_resumes() {
        assert_eq!(
            decide_for_lifecycle(&on(), &good(), false, true),
            Decision::Run
        );
        assert_eq!(
            decide_for_lifecycle(&on(), &good(), false, false),
            Decision::Pause(PauseReason::Backgrounded)
        );
        assert_eq!(
            decide_for_lifecycle(&MiningPrefs::default(), &good(), false, false),
            Decision::Pause(PauseReason::TurnedOff)
        );
    }
}
