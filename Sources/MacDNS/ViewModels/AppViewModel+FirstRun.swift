// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
@preconcurrency import UserNotifications

/// The first-run window's steps and the fresh install setup they start.
@MainActor
extension AppViewModel {
    // MARK: - First Run

    /// Runs the trial step and hands over to `enableDNS()` unless the license
    /// blocks Enable, the app runs outside /Applications or the window was
    /// closed meanwhile. Returns true when it handed over.
    func turnOnFromFirstRun(windowOpen: @MainActor () -> Bool) async -> Bool {
        guard !firstRunPreparing else { return false }
        firstRunPreparing = true
        defer { firstRunPreparing = false }
        let startGeneration = dnsLifecycleGeneration

        let outcome = await makeFirstRunTrialStep(requestTrial: { [weak self] in
            guard let self else { return nil }
            return await storeFirstRunLicense(
                XPCClient.shared.validateLicenseAsync(),
                request: "trial request"
            )
        }).run()
        firstRunTrialStepFinished = true
        logger.info("First run Turn On: \(String(describing: outcome), privacy: .public)")

        guard
            FirstRunStepPolicy.handsOffToEnable(
                outcome,
                windowOpen: windowOpen(),
                startGeneration: startGeneration,
                currentGeneration: dnsLifecycleGeneration
            )
        else {
            if outcome == .licensed(blocksEnable: true) {
                licenseActivationFeedback = nil
                firstRunTrialEnded = true
            }
            updateStatusMessage()
            firstRunApprovedStep = nil
            return false
        }
        return startFreshInstallEnable()
    }

    /// Close and quit: requests the trial without waiting for the answer and
    /// leaves protection off. A step queued by a close that a removal
    /// overtook does nothing.
    func dismissFirstRun() async {
        guard !servicesRemovalRequested, !servicesRemoved else {
            logger.info("First run dismissed after services were removed, trial step skipped")
            return
        }
        let outcome = await makeFirstRunTrialStep(requestTrial: {
            Task { _ = await XPCClient.shared.validateLicenseAsync() }
            return nil
        }).run()
        firstRunTrialStepFinished = true
        logger.info("First run dismissed: \(String(describing: outcome), privacy: .public)")
        updateStatusMessage()
    }

    /// Activates a key from the Trial ended step and hands over to
    /// `enableDNS()` on success while the window is still open. On failure
    /// `licenseActivationFeedback` holds the reason. Returns true when it
    /// handed over.
    func activateLicenseAndTurnOn(key: String, windowOpen: @MainActor () -> Bool) async -> Bool {
        guard !firstRunPreparing else { return false }
        firstRunPreparing = true
        defer { firstRunPreparing = false }
        let startGeneration = dnsLifecycleGeneration

        guard await performLicenseActivation(key: key) else { return false }
        storeFirstRunLicense(
            await XPCClient.shared.getLicenseInfoAsync(),
            request: "license refresh after activation"
        )
        guard !LicenseDecisions.blocksEnable(licenseInfo, agentInstalled: agentInstalled) else {
            logger.warning("First run activation succeeded but the known license still blocks Enable")
            firstRunTrialEnded = true
            return false
        }
        firstRunTrialEnded = false
        guard
            FirstRunStepPolicy.handsOffToEnable(
                .licensed(blocksEnable: false),
                windowOpen: windowOpen(),
                startGeneration: startGeneration,
                currentGeneration: dnsLifecycleGeneration
            )
        else {
            updateStatusMessage()
            return false
        }
        return startFreshInstallEnable()
    }

    /// Hands over to `enableDNS()` as a fresh install setup. Returns false when
    /// Enable refused to start, so the first-run window stays open.
    @discardableResult
    private func startFreshInstallEnable() -> Bool {
        guard enableDNS(asFreshInstallSetup: true) else {
            firstRunApprovedStep = nil
            return false
        }
        return true
    }

    /// The first-run window's "Try Again".
    func retryFreshInstallSetup() {
        startFreshInstallEnable()
    }

    /// The first-run window's "Continue" while a step waits for it.
    func continueFirstRunStep() {
        openFirstRunContinueGate()
    }

    /// The first-run window's "Skip" on the notifications step.
    func skipFirstRunNotifications() {
        firstRunNotificationsSkipped = true
        if firstRunAwaitingContinue == .notifications {
            openFirstRunContinueGate()
        }
        firstRunNotificationWait?.end()
    }

    /// Ends the open Continue gate and the notification wait without
    /// skipping, for a window close. Setup goes on without the window.
    func endFirstRunWaits() {
        openFirstRunContinueGate()
        firstRunNotificationWait?.end()
    }

    /// Holds the fresh install Enable before the macOS request of `step`
    /// until the window answers. An attempt superseded before the gate exists
    /// returns at once, because the lifecycle `didSet` had no gate to end.
    func awaitFirstRunContinue(on step: FirstRunSetupStep, stepDone: Bool, generation: UInt64) async {
        guard persistedStateAvailability == .loaded, isCurrentDNSLifecycle(generation) else { return }
        guard
            FirstRunContinueGate.waits(
                stepDone: stepDone,
                windowOpen: firstRunWindowOpen,
                approved: firstRunApprovedStep == step
            )
        else { return }
        let gate = FirstRunContinueGate()
        firstRunContinueGate = gate
        firstRunAwaitingContinue = step
        logger.info("First run: waiting for Continue on \(String(describing: step), privacy: .public)")
        await gate.wait()
        if firstRunContinueGate === gate {
            firstRunContinueGate = nil
            firstRunAwaitingContinue = nil
        }
    }

    private func openFirstRunContinueGate() {
        firstRunContinueGate?.open()
        firstRunContinueGate = nil
        firstRunAwaitingContinue = nil
    }

    func updateLateProviderRegistrationDeferral() {
        extensionManager.defersLateProviderRegistration = FreshInstallSetupPolicy.defersLateProviderRegistration(
            windowOpen: firstRunWindowOpen,
            setupGeneration: freshInstallSetupGeneration,
            currentGeneration: dnsLifecycleGeneration
        )
    }

    func refreshNotificationAuthorization() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        notificationsDecided = settings.authorizationStatus != .notDetermined
    }

    /// Asks for notifications and holds the setup until the user answers,
    /// skips or closes the window. Returns false when the request stays after
    /// protection starts. A superseded attempt neither waits nor asks.
    func awaitFirstRunNotificationAnswer(generation: UInt64) async -> Bool {
        await refreshNotificationAuthorization()
        guard persistedStateAvailability == .loaded, isCurrentDNSLifecycle(generation) else { return true }
        switch FirstRunNotificationWait.request(
            notificationsDecided: notificationsDecided,
            skipped: firstRunNotificationsSkipped,
            windowOpen: firstRunWindowOpen
        ) {
        case .skipped:
            return true
        case .afterProtectionStarts:
            return false
        case .beforeResolver:
            break
        }
        let wait = FirstRunNotificationWait()
        firstRunNotificationWait = wait
        logger.info("First run: waiting for the notification answer")
        await wait.wait { [weak self] in
            guard let self, persistedStateAvailability == .loaded, isCurrentDNSLifecycle(generation) else { return }
            await requestNotificationAuthorization()
        }
        if firstRunNotificationWait === wait {
            firstRunNotificationWait = nil
        }
        await refreshNotificationAuthorization()
        return true
    }

    private func makeFirstRunTrialStep(
        requestTrial: @escaping () async -> LicenseInfo?
    ) -> FirstRunTrialStep {
        FirstRunTrialStep(
            isSupportedLocation: FirstRunStepPolicy.isSupportedInstallLocation(Bundle.main.bundleURL),
            agentInstalled: agentInstalled,
            installAgent: { [weak self] in try await self?.installAgent() },
            licenseInfo: { [weak self] in
                guard let self else { return nil }
                return await storeFirstRunLicense(
                    XPCClient.shared.getLicenseInfoAsync(),
                    request: "license lookup"
                )
            },
            requestTrial: requestTrial,
            now: Date.init
        )
    }

    @discardableResult
    private func storeFirstRunLicense(
        _ result: Result<LicenseInfo, XPCError>,
        request: String
    ) -> LicenseInfo? {
        switch result {
        case .success(let info):
            licenseInfo = info
            return info
        case .failure(let error):
            logger.warning(
                "First run \(request, privacy: .public) failed: \(error.localizedDescription, privacy: .public)"
            )
            return nil
        }
    }

    // MARK: - Fresh Install Setup

    /// Runs when an Enable attempt ends. Only the current attempt of a fresh
    /// install reports. The happy path shows nothing, because macOS asks for its
    /// approvals and the app opens System Settings itself. A restart or a
    /// failure, which macOS does not explain, gets one alert.
    func reportFreshInstallSetupOutcome(for lifecycleGeneration: UInt64) {
        guard
            FreshInstallSetupPolicy.reportsAttempt(
                setupGeneration: freshInstallSetupGeneration,
                attemptGeneration: lifecycleGeneration,
                currentGeneration: dnsLifecycleGeneration,
                isStopping: isStoppingDNS,
                updateSuspended: softwareUpdateSuspended
            )
        else {
            freshInstallSetupGeneration = FreshInstallSetupPolicy.setupGenerationAfterSupersededAttempt(
                lifecycleGeneration,
                setupGeneration: freshInstallSetupGeneration
            )
            return
        }
        let outcome = FreshInstallSetupPolicy(
            protectionActive: protectionStatus.protectionActive,
            restartRequired: extensionNotice == .restartRequired,
            approvalRequired: agentNeedsPermissionApproval || extensionManager.needsUserApproval,
            enableCompleted: isEnabled && runtimeDNSDesired
        ).outcome
        freshInstallSetupOutcome = outcome
        freshInstallSetupFailureMessage = outcome == .failed ? statusMessage : nil
        switch outcome {
        case .waitingForApproval:
            return
        case .done:
            freshInstallSetupGeneration = nil
        case .restartRequired:
            freshInstallSetupGeneration = nil
            logger.warning("Fresh install: restart required to finish setup")
            guard !firstRunWindowOpen else { return }
            FreshInstallSetupAlert.presentRestartRequired()
        case .failed:
            freshInstallSetupGeneration = nil
            logger.error("Fresh install: protection did not start: \(self.statusMessage, privacy: .public)")
            guard !firstRunWindowOpen else { return }
            FreshInstallSetupAlert.presentFailure(message: statusMessage) { [weak self] tryAgain in
                guard tryAgain, let self else { return }
                startFreshInstallEnable()
            }
        }
    }
}
