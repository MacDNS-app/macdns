pub enum ProxyReadinessAction {
    NotifyProxyEnable,
    NotifyProxyDisable,
    SetBypassRequested(bool),
    WakeBypassProbe,
}

pub fn proxy_readiness_start_actions(keep_proxy_bypass: bool) -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::NotifyProxyEnable,
        ProxyReadinessAction::SetBypassRequested(keep_proxy_bypass),
        ProxyReadinessAction::WakeBypassProbe,
    ]
}

pub fn proxy_readiness_stop_actions() -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::SetBypassRequested(true),
        ProxyReadinessAction::WakeBypassProbe,
        ProxyReadinessAction::NotifyProxyDisable,
    ]
}

pub fn proxy_readiness_captive_bypass_actions() -> Vec<ProxyReadinessAction> {
    vec![
        ProxyReadinessAction::SetBypassRequested(true),
        ProxyReadinessAction::WakeBypassProbe,
    ]
}
