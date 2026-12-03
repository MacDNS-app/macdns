pub enum ProviderState {
    Intercepting,
    Bypass,
    Unknown,
}

impl ProviderState {
    pub fn from_snapshot(state: Option<&str>) -> Self {
        match state {
            Some("intercepting") => Self::Intercepting,
            Some("bypass") => Self::Bypass,
            _ => Self::Unknown,
        }
    }
}

pub enum ProtectionStatus {
    Active,
    ProviderBypass,
    ProviderUnknown,
}

pub fn protection_status(provider: ProviderState) -> ProtectionStatus {
    match provider {
        ProviderState::Unknown => ProtectionStatus::ProviderUnknown,
        ProviderState::Bypass => ProtectionStatus::ProviderBypass,
        ProviderState::Intercepting => ProtectionStatus::Active,
    }
}
