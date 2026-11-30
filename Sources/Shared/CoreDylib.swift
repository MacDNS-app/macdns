// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

/// Errors raised while locating or opening `libmacdns_resolver.dylib`.
public enum CoreDylibError: Error, LocalizedError, Equatable, Sendable {
    case libraryNotFound(path: String, message: String)
    case dlopenFailed(path: String, message: String)

    public var errorDescription: String? {
        switch self {
        case .libraryNotFound(_, let message):
            return message
        case .dlopenFailed(_, let message):
            return message
        }
    }
}

/// Process-wide owner of the `libmacdns_resolver.dylib` handle.
///
/// `dlopen` runs at most once per process lifetime and the handle is never
/// `dlclose`d or cleared, so function pointers resolved from it remain valid
/// across resolver start/stop cycles. Opening the dylib has zero side effects
/// in the App (no callbacks registered, no logger touched, no state opened).
public final class CoreDylib: @unchecked Sendable {
    public static let shared = CoreDylib()

    private let lock = NSLock()
    private let pathProvider: () -> Result<String, CoreDylibError>
    private var handle: UnsafeMutableRawPointer?
    private var loadedPath: String?
    private var _lastError: CoreDylibError?
    /// Set only by the test initializer. `ConfigBindings.validate` hands it
    /// the request instead of calling the dylib.
    let configAnswer: ((Data, Data?, Data?) -> Result<ConfigEnvelope, ConfigBindingsError>)?
    /// Set only by the test initializer. `ConfigBindings.store` hands it the
    /// request instead of calling the dylib.
    let storeAnswer: ((Data, Data?, Data?) -> Result<ConfigEnvelope, ConfigBindingsError>)?

    private init() {
        self.pathProvider = Self.resolveLibraryPath
        self.configAnswer = nil
        self.storeAnswer = nil
    }

    public init(pathProvider: @escaping () -> Result<String, CoreDylibError>) {
        self.pathProvider = pathProvider
        self.configAnswer = nil
        self.storeAnswer = nil
    }

    /// Test seam: a configuration core whose `dns_config_validate_json`
    /// answers are `configAnswer(meta, doc1, doc2)` and whose
    /// `dns_config_store_json` answers are `storeAnswer(meta, doc1, doc2)`.
    /// It loads no dylib, so without `storeAnswer` every store op answers
    /// `.dylibUnavailable`.
    init(
        configAnswer: @escaping (Data, Data?, Data?) -> Result<ConfigEnvelope, ConfigBindingsError>,
        storeAnswer: ((Data, Data?, Data?) -> Result<ConfigEnvelope, ConfigBindingsError>)? = nil
    ) {
        self.pathProvider = {
            .failure(.libraryNotFound(path: "", message: "test configuration core has no dylib"))
        }
        self.configAnswer = configAnswer
        self.storeAnswer = storeAnswer
    }

    /// Filesystem path of the loaded dylib, or `nil` if not yet loaded.
    public var currentLoadedPath: String? {
        lock.withLock { loadedPath }
    }

    /// Most recent load error, if the last `ensureLoaded()` attempt failed.
    public var lastError: CoreDylibError? {
        lock.withLock { _lastError }
    }

    /// Idempotently loads `libmacdns_resolver.dylib` and returns the cached
    /// handle. A failed load never caches a broken handle.
    public func ensureLoaded() -> Result<UnsafeMutableRawPointer, CoreDylibError> {
        lock.lock()
        defer { lock.unlock() }

        if let existing = handle {
            return .success(existing)
        }

        let resolvedPath: String
        switch pathProvider() {
        case .success(let path):
            resolvedPath = path
        case .failure(let error):
            _lastError = error
            return .failure(error)
        }

        guard let loaded = loadHandleLocked(path: resolvedPath) else {
            let error =
                _lastError
                ?? .dlopenFailed(
                    path: resolvedPath,
                    message: "dlopen failed for '\(resolvedPath)': unknown error"
                )
            return .failure(error)
        }

        loadedPath = resolvedPath
        _lastError = nil
        return .success(loaded)
    }

    /// Convenience wrapper returning the cached `dlopen` handle or `nil` on error.
    public func loadHandle() -> UnsafeMutableRawPointer? {
        switch ensureLoaded() {
        case .success(let h):
            return h
        case .failure:
            return nil
        }
    }

    /// Resolves a raw symbol pointer from the loaded dylib, loading it first if needed.
    public func rawSymbol(_ name: String) -> UnsafeMutableRawPointer? {
        guard case .success(let h) = ensureLoaded() else {
            return nil
        }
        return dlsym(h, name)
    }

    /// Resolves a typed symbol from the loaded dylib, loading it first if needed.
    public func symbol<T>(_ name: String, as type: T.Type = T.self) -> T? {
        guard let ptr = rawSymbol(name) else {
            return nil
        }
        return unsafeBitCast(ptr, to: T.self)
    }

    private static func resolveLibraryPath() -> Result<String, CoreDylibError> {
        #if DEBUG
            if let override = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"] {
                let trimmed = override.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    return .success(trimmed)
                }
            }
            let defaultPath = PathResolver.resolverDylib
            if !FileManager.default.fileExists(atPath: defaultPath) {
                return .failure(
                    .libraryNotFound(
                        path: defaultPath,
                        message:
                            "libmacdns_resolver.dylib not found at '\(defaultPath)'; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH"
                    )
                )
            }
            return .success(defaultPath)
        #else
            let defaultPath = PathResolver.resolverDylib
            if !FileManager.default.fileExists(atPath: defaultPath) {
                return .failure(
                    .libraryNotFound(
                        path: defaultPath,
                        message: "libmacdns_resolver.dylib not found at '\(defaultPath)'"
                    )
                )
            }
            return .success(defaultPath)
        #endif
    }

    private func loadHandleLocked(path: String) -> UnsafeMutableRawPointer? {
        guard handle == nil else {
            return handle
        }
        guard let h = dlopen(path, RTLD_LAZY | RTLD_LOCAL) else {
            let errMsg = dlerror().map { String(cString: $0) } ?? "unknown"
            #if DEBUG
                let hint = "; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH"
            #else
                let hint = ""
            #endif
            _lastError = .dlopenFailed(
                path: path,
                message: "dlopen failed for '\(path)': \(errMsg)\(hint)"
            )
            return nil
        }
        handle = h
        return h
    }
}
