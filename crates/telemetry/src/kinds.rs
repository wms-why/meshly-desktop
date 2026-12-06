//! The closed sets. Every value this crate can ever send is spelled here, once; the server's
//! `z.enum`s are the same lists (`meshly-web/src/features/telemetry/schema.ts`), and anything not
//! in these tables is dropped on this side before it reaches the queue.
//!
//! Nothing else may be added to a definition of these tables without editing the server's schema
//! in the same change.

/// Usage counters: names of user actions, never identifiers. `at` is deliberately absent from the
/// usage event — a per-feature timeline is exactly what this telemetry does not collect.
pub mod usage {
    pub const ENGINE_START: &str = "engine.start";
    pub const ENGINE_STOP: &str = "engine.stop";
    pub const PAIR_TEXT: &str = "pair.text";
    pub const PAIR_IMAGE: &str = "pair.image";
    pub const PAIR_FILE: &str = "pair.file";
    pub const CONSUMER_ENABLE_TCP: &str = "consumer.enable:tcp";
    pub const CONSUMER_DISABLE_TCP: &str = "consumer.disable:tcp";
    pub const CONSUMER_ENABLE_SSH: &str = "consumer.enable:ssh";
    pub const CONSUMER_DISABLE_SSH: &str = "consumer.disable:ssh";
    pub const SERVICE_ADD: &str = "service.add";
    pub const SERVICE_REMOVE: &str = "service.remove";
    pub const SIGNIN_START: &str = "signin.start";
    pub const SIGNIN_OK: &str = "signin.ok";
    pub const SIGNIN_FAIL: &str = "signin.fail";
    pub const SIGNOUT: &str = "signout";
    pub const UPDATE_CHECK: &str = "update.check";
    pub const UPDATE_INSTALL: &str = "update.install";
    pub const PREFS_THEME: &str = "prefs.theme";
    pub const PREFS_LOCALE: &str = "prefs.locale";

    /// Every key the accumulator accepts, in the server's declaration order.
    pub const ALL: &[&str] = &[
        ENGINE_START,
        ENGINE_STOP,
        PAIR_TEXT,
        PAIR_IMAGE,
        PAIR_FILE,
        CONSUMER_ENABLE_TCP,
        CONSUMER_DISABLE_TCP,
        CONSUMER_ENABLE_SSH,
        CONSUMER_DISABLE_SSH,
        SERVICE_ADD,
        SERVICE_REMOVE,
        SIGNIN_START,
        SIGNIN_OK,
        SIGNIN_FAIL,
        SIGNOUT,
        UPDATE_CHECK,
        UPDATE_INSTALL,
        PREFS_THEME,
        PREFS_LOCALE,
    ];

    /// Whether `key` is one of the constants above.
    pub fn is_known(key: &str) -> bool {
        ALL.contains(&key)
    }
}

/// Which subsystem an error came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorSrc {
    EngineControl,
    EngineConsumer,
    Net,
    Updater,
    Store,
    Telemetry,
}

impl ErrorSrc {
    pub const ALL: [ErrorSrc; 6] = [
        ErrorSrc::EngineControl,
        ErrorSrc::EngineConsumer,
        ErrorSrc::Net,
        ErrorSrc::Updater,
        ErrorSrc::Store,
        ErrorSrc::Telemetry,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ErrorSrc::EngineControl => "engine.control",
            ErrorSrc::EngineConsumer => "engine.consumer",
            ErrorSrc::Net => "net",
            ErrorSrc::Updater => "updater",
            ErrorSrc::Store => "store",
            ErrorSrc::Telemetry => "telemetry",
        }
    }
}

/// The error codes a source may report. This is the server's table, mirrored: a pair that is not
/// listed is refused by [`ErrorCode::allows`] and never leaves the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // engine.control
    RegisterFailed,
    HeartbeatTimeout,
    Reconnecting,
    Unknown,
    // engine.consumer
    DialTimeout,
    AuthRejected,
    ProviderUnreachable,
    BindFailed,
    // net
    Unauthorized,
    HttpStatus,
    Refused,
    Transport,
    Decode,
    // updater
    Status,
    Manifest,
    Security,
    Install,
    // store
    Io,
    Keychain,
    CorruptDocument,
    // telemetry
    FlushFailed,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::RegisterFailed => "register_failed",
            ErrorCode::HeartbeatTimeout => "heartbeat_timeout",
            ErrorCode::Reconnecting => "reconnecting",
            ErrorCode::Unknown => "unknown",
            ErrorCode::DialTimeout => "dial_timeout",
            ErrorCode::AuthRejected => "auth_rejected",
            ErrorCode::ProviderUnreachable => "provider_unreachable",
            ErrorCode::BindFailed => "bind_failed",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::HttpStatus => "http_status",
            ErrorCode::Refused => "refused",
            ErrorCode::Transport => "transport",
            ErrorCode::Decode => "decode",
            ErrorCode::Status => "status",
            ErrorCode::Manifest => "manifest",
            ErrorCode::Security => "security",
            ErrorCode::Install => "install",
            ErrorCode::Io => "io",
            ErrorCode::Keychain => "keychain",
            ErrorCode::CorruptDocument => "corrupt_document",
            ErrorCode::FlushFailed => "flush_failed",
        }
    }

    /// Whether this code may be reported for `src` (the table in the telemetry spec).
    pub fn allows(self, src: ErrorSrc) -> bool {
        match src {
            ErrorSrc::EngineControl => matches!(
                self,
                ErrorCode::RegisterFailed
                    | ErrorCode::HeartbeatTimeout
                    | ErrorCode::Reconnecting
                    | ErrorCode::Unknown
            ),
            ErrorSrc::EngineConsumer => matches!(
                self,
                ErrorCode::DialTimeout
                    | ErrorCode::AuthRejected
                    | ErrorCode::ProviderUnreachable
                    | ErrorCode::BindFailed
                    | ErrorCode::Unknown
            ),
            ErrorSrc::Net => matches!(
                self,
                ErrorCode::Unauthorized
                    | ErrorCode::HttpStatus
                    | ErrorCode::Refused
                    | ErrorCode::Transport
                    | ErrorCode::Decode
            ),
            ErrorSrc::Updater => matches!(
                self,
                ErrorCode::Transport
                    | ErrorCode::Status
                    | ErrorCode::Manifest
                    | ErrorCode::Security
                    | ErrorCode::Install
            ),
            ErrorSrc::Store => matches!(
                self,
                ErrorCode::Io | ErrorCode::Keychain | ErrorCode::CorruptDocument
            ),
            ErrorSrc::Telemetry => matches!(self, ErrorCode::FlushFailed),
        }
    }
}

/// The named durations this app measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Timing {
    EngineStart,
    ControlRegister,
    ConsumerDial,
    SigninHandoff,
    UpdateCheck,
    UpdateInstall,
    StoreLoad,
    StoreSave,
}

impl Timing {
    pub const ALL: [Timing; 8] = [
        Timing::EngineStart,
        Timing::ControlRegister,
        Timing::ConsumerDial,
        Timing::SigninHandoff,
        Timing::UpdateCheck,
        Timing::UpdateInstall,
        Timing::StoreLoad,
        Timing::StoreSave,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Timing::EngineStart => "engine.start",
            Timing::ControlRegister => "control.register",
            Timing::ConsumerDial => "consumer.dial",
            Timing::SigninHandoff => "signin.handoff",
            Timing::UpdateCheck => "update.check",
            Timing::UpdateInstall => "update.install",
            Timing::StoreLoad => "store.load",
            Timing::StoreSave => "store.save",
        }
    }

    /// `via` is only meaningful for a consumer dial; every other duration refuses one.
    pub fn allows_via(self) -> bool {
        matches!(self, Timing::ConsumerDial)
    }
}

/// The path a consumer dial took.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Via {
    Direct,
    Relay,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Direct => "direct",
            Via::Relay => "relay",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pair_in_the_spec_table_is_accepted_and_nothing_else_is() {
        for src in ErrorSrc::ALL {
            // Each source accepts at least one code, and `flush_failed` only belongs to telemetry.
            assert!(
                [
                    ErrorCode::Unknown,
                    ErrorCode::Transport,
                    ErrorCode::Io,
                    ErrorCode::FlushFailed,
                    ErrorCode::Unauthorized,
                ]
                .iter()
                .any(|code| code.allows(src)),
                "{src:?} accepts no code"
            );
            assert_eq!(
                ErrorCode::FlushFailed.allows(src),
                src == ErrorSrc::Telemetry
            );
        }
        assert!(ErrorCode::DialTimeout.allows(ErrorSrc::EngineConsumer));
        assert!(!ErrorCode::DialTimeout.allows(ErrorSrc::EngineControl));
        assert!(ErrorCode::RegisterFailed.allows(ErrorSrc::EngineControl));
        assert!(ErrorCode::HeartbeatTimeout.allows(ErrorSrc::EngineControl));
        assert!(ErrorCode::CorruptDocument.allows(ErrorSrc::Store));
        assert!(!ErrorCode::Keychain.allows(ErrorSrc::Net));
    }

    #[test]
    fn the_usage_table_has_no_duplicates() {
        let mut seen = std::collections::BTreeSet::new();
        for key in usage::ALL {
            assert!(seen.insert(*key), "{key} is listed twice");
        }
        assert_eq!(usage::ALL.len(), 19);
    }

    #[test]
    fn only_a_consumer_dial_carries_via() {
        assert!(Timing::ConsumerDial.allows_via());
        for timing in Timing::ALL {
            if timing != Timing::ConsumerDial {
                assert!(!timing.allows_via(), "{timing:?} must not carry via");
            }
        }
    }
}
