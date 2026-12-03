import Foundation

extension AppViewModel {
    // A Darwin notification is an unauthenticated hint: the callback may only
    // hand work off, never change displayed state.
    func observeBypassHints() {
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, observer, _, _, _ in
                guard let observer else { return }
                let model = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                model.enqueueHealthEvaluation()
            },
            "app.macdns.bypass-disable" as CFString,
            nil,
            .deliverImmediately)
    }

    func enqueueHealthEvaluation() {
        healthQueue.async { [weak self] in
            self?.refreshRuntimeState()
        }
    }
}
