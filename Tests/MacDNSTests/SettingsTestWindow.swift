// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import AppKit

/// A window for tests that identify it as the Settings window. It never becomes key.
///
/// A Settings window that becomes key makes `SettingsWindowController.settingsDidAppear()`
/// switch the test process to `.regular` and activate it. A test that then restores the
/// launch policy (`.prohibited`) while the app is active and regular makes AppKit hide the
/// app. The hide event stays queued until the next test pumps events, and it orders that
/// test's Settings window out before the window can report itself visible.
final class SettingsTestWindow: NSWindow {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}
