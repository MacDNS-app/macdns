// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

/// A decoded answer of `dns_captive_eval_json`.
public enum CaptiveEnvelope {
    /// The op ran. `data` is the op's result as `JSONSerialization` decodes it.
    /// Every policy outcome, rejection, or retry verdict travels inside `data`.
    case ok(data: Any)
    case protocolError(code: String, message: String)
}

/// Function pointers into `libmacdns_resolver.dylib` for the captive-portal ABI.
///
/// Loads through `CoreDylib`, which has no side effects, so the App and the
/// Agent can both use the core without starting the resolver. The exports work
/// before `dns_init`. Every answer is released through `dns_captive_free_json`
/// in a `defer`.
public struct CaptiveBindings {
    public typealias CaptiveEventCallbackFn =
        @convention(c) (Int32, Int32, Int32, UInt64, UInt64, UInt64) -> Void
    public typealias CaptiveDHCPRefreshCallbackFn = @convention(c) () -> Void
    public typealias PlatformHttpReplySinkFn =
        @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int) -> Void
    public typealias PlatformHttpTransportCallbackFn =
        @convention(c) (
            UInt64,
            UnsafePointer<UInt8>?,
            Int,
            UnsafeMutableRawPointer?,
            PlatformHttpReplySinkFn
        ) -> Void

    typealias DnsCaptiveEvalJsonFn =
        @convention(c) (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?
    typealias DnsCaptiveFreeJsonFn = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    typealias SetEventCallbackFn = @convention(c) (CaptiveEventCallbackFn?) -> Int32
    typealias SetDHCPRefreshCallbackFn = @convention(c) (CaptiveDHCPRefreshCallbackFn?) -> Int32
    typealias SetHttpTransportFn = @convention(c) (PlatformHttpTransportCallbackFn?) -> Int32
    typealias SetDHCPServersFn = @convention(c) (UnsafePointer<UInt8>?, Int) -> Int32
    typealias InvalidateNetworkFn = @convention(c) () -> Int32
    typealias SupersedeProbesFn = @convention(c) () -> Int32
    typealias CurrentProbeGenerationFn = @convention(c) () -> UInt64
    typealias GetStatusFn = @convention(c) () -> Int32
    typealias ForceRecheckFn = @convention(c) (Int32, UInt64) -> Int32
    typealias SchedulePrepRetryFn = @convention(c) (UInt64, Int32, Int32) -> Int32

    let fnCaptiveEvalJson: DnsCaptiveEvalJsonFn
    let fnCaptiveFreeJson: DnsCaptiveFreeJsonFn
    let fnSetEventCallback: SetEventCallbackFn
    let fnSetDHCPRefreshCallback: SetDHCPRefreshCallbackFn
    let fnSetHttpTransport: SetHttpTransportFn
    let fnSetDHCPServers: SetDHCPServersFn
    let fnInvalidateNetwork: InvalidateNetworkFn
    let fnSupersedeProbes: SupersedeProbesFn
    let fnCurrentProbeGeneration: CurrentProbeGenerationFn
    let fnGetStatus: GetStatusFn
    let fnForceRecheck: ForceRecheckFn
    let fnSchedulePrepRetry: SchedulePrepRetryFn

    /// Resolves the bindings. A failed load is never cached, so a later call
    /// succeeds once `CoreDylib` can load the dylib.
    static func load(from dylib: CoreDylib) -> Result<CaptiveBindings, ConfigBindingsError> {
        let handle: UnsafeMutableRawPointer
        switch dylib.ensureLoaded() {
        case .success(let loaded):
            handle = loaded
        case .failure(let error):
            return .failure(.dylibUnavailable(error))
        }
        func sym<T>(_ name: String) -> T? {
            guard let pointer = dlsym(handle, name) else { return nil }
            return unsafeBitCast(pointer, to: T.self)
        }
        guard let fnCaptiveEvalJson: DnsCaptiveEvalJsonFn = sym("dns_captive_eval_json") else {
            return .failure(.symbolMissing("dns_captive_eval_json"))
        }
        guard let fnCaptiveFreeJson: DnsCaptiveFreeJsonFn = sym("dns_captive_free_json") else {
            return .failure(.symbolMissing("dns_captive_free_json"))
        }
        guard let fnSetEventCallback: SetEventCallbackFn = sym("dns_captive_set_event_callback") else {
            return .failure(.symbolMissing("dns_captive_set_event_callback"))
        }
        guard let fnSetDHCPRefreshCallback: SetDHCPRefreshCallbackFn = sym("dns_captive_set_dhcp_refresh_callback")
        else {
            return .failure(.symbolMissing("dns_captive_set_dhcp_refresh_callback"))
        }
        guard let fnSetHttpTransport: SetHttpTransportFn = sym("dns_captive_set_http_transport_callback") else {
            return .failure(.symbolMissing("dns_captive_set_http_transport_callback"))
        }
        guard let fnSetDHCPServers: SetDHCPServersFn = sym("dns_captive_set_dhcp_servers") else {
            return .failure(.symbolMissing("dns_captive_set_dhcp_servers"))
        }
        guard let fnInvalidateNetwork: InvalidateNetworkFn = sym("dns_captive_invalidate_network") else {
            return .failure(.symbolMissing("dns_captive_invalidate_network"))
        }
        guard let fnSupersedeProbes: SupersedeProbesFn = sym("dns_captive_supersede_pending_probes") else {
            return .failure(.symbolMissing("dns_captive_supersede_pending_probes"))
        }
        guard let fnCurrentProbeGeneration: CurrentProbeGenerationFn = sym("dns_captive_current_probe_generation")
        else {
            return .failure(.symbolMissing("dns_captive_current_probe_generation"))
        }
        guard let fnGetStatus: GetStatusFn = sym("dns_captive_get_status") else {
            return .failure(.symbolMissing("dns_captive_get_status"))
        }
        guard let fnForceRecheck: ForceRecheckFn = sym("dns_captive_force_recheck") else {
            return .failure(.symbolMissing("dns_captive_force_recheck"))
        }
        guard let fnSchedulePrepRetry: SchedulePrepRetryFn = sym("dns_captive_schedule_prep_retry") else {
            return .failure(.symbolMissing("dns_captive_schedule_prep_retry"))
        }
        return .success(
            CaptiveBindings(
                fnCaptiveEvalJson: fnCaptiveEvalJson,
                fnCaptiveFreeJson: fnCaptiveFreeJson,
                fnSetEventCallback: fnSetEventCallback,
                fnSetDHCPRefreshCallback: fnSetDHCPRefreshCallback,
                fnSetHttpTransport: fnSetHttpTransport,
                fnSetDHCPServers: fnSetDHCPServers,
                fnInvalidateNetwork: fnInvalidateNetwork,
                fnSupersedeProbes: fnSupersedeProbes,
                fnCurrentProbeGeneration: fnCurrentProbeGeneration,
                fnGetStatus: fnGetStatus,
                fnForceRecheck: fnForceRecheck,
                fnSchedulePrepRetry: fnSchedulePrepRetry
            )
        )
    }

    public static func setEventCallback(
        _ callback: CaptiveEventCallbackFn?,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnSetEventCallback(callback) == 1
    }

    public static func setDHCPRefreshCallback(
        _ callback: CaptiveDHCPRefreshCallbackFn?,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnSetDHCPRefreshCallback(callback) == 1
    }

    public static func setHttpTransportCallback(
        _ callback: PlatformHttpTransportCallbackFn?,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnSetHttpTransport(callback) == 1
    }

    public static func setDHCPServers(
        _ servers: [String],
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard
            case .success(let bindings) = load(from: dylib),
            let data = try? JSONSerialization.data(withJSONObject: servers)
        else {
            return false
        }
        return Self.withPart(data) { ptr, len in
            bindings.fnSetDHCPServers(ptr, len) == 1
        }
    }

    public static func invalidateNetwork(dylib: CoreDylib = .shared) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnInvalidateNetwork() == 1
    }

    public static func supersedePendingProbes(dylib: CoreDylib = .shared) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnSupersedeProbes() == 1
    }

    public static func currentProbeGeneration(dylib: CoreDylib = .shared) -> UInt64 {
        guard case .success(let bindings) = load(from: dylib) else { return 0 }
        return bindings.fnCurrentProbeGeneration()
    }

    public static func getStatus(dylib: CoreDylib = .shared) -> Int32 {
        guard case .success(let bindings) = load(from: dylib) else { return 0 }
        return bindings.fnGetStatus()
    }

    public static func forceRecheck(
        trigger: Int32,
        lifecycleGeneration: UInt64,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnForceRecheck(trigger, lifecycleGeneration) == 1
    }

    public static func schedulePrepRetry(
        lifecycleGeneration: UInt64,
        failureCount: Int32,
        maxFailures: Int32,
        dylib: CoreDylib = .shared
    ) -> Bool {
        guard case .success(let bindings) = load(from: dylib) else { return false }
        return bindings.fnSchedulePrepRetry(lifecycleGeneration, failureCount, maxFailures) == 1
    }

    /// Runs one captive-portal op. `meta` is the `{"op": ...}` control object.
    /// An empty `Data` is sent as a non-NULL pointer with length 0, which the
    /// ABI rejects as `invalid_json`.
    public static func eval(
        meta: Data,
        dylib: CoreDylib = .shared
    ) -> Result<CaptiveEnvelope, ConfigBindingsError> {
        switch load(from: dylib) {
        case .success(let bindings):
            return bindings.eval(meta: meta)
        case .failure(let error):
            return .failure(error)
        }
    }

    func eval(meta: Data) -> Result<CaptiveEnvelope, ConfigBindingsError> {
        let answer: Data? = Self.withPart(meta) { metaPtr, metaLen in
            guard let ptr = fnCaptiveEvalJson(metaPtr, metaLen) else {
                return nil
            }
            defer { fnCaptiveFreeJson(ptr) }
            return Data(bytes: ptr, count: strlen(ptr))
        }
        guard let answer else {
            return .failure(.noAnswer)
        }
        return Self.decodeEnvelope(answer)
    }

    private static func withPart<R>(_ data: Data, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        if data.isEmpty {
            var placeholder: UInt8 = 0
            return withUnsafePointer(to: &placeholder) { body($0, 0) }
        }
        return data.withUnsafeBytes { raw in
            body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
        }
    }

    /// Decodes an envelope, rejecting any shape outside the contract instead
    /// of guessing.
    static func decodeEnvelope(_ answer: Data) -> Result<CaptiveEnvelope, ConfigBindingsError> {
        guard let object = try? JSONSerialization.jsonObject(with: answer) as? [String: Any] else {
            return .failure(.malformedEnvelope("not a JSON object"))
        }
        guard object.count == 2, let ok = object["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID() else {
            return .failure(.malformedEnvelope("expected exactly ok and data or error"))
        }
        if ok.boolValue {
            guard let data = object["data"] else {
                return .failure(.malformedEnvelope("ok envelope has no data"))
            }
            return .success(.ok(data: data))
        }
        guard
            let error = object["error"] as? [String: Any],
            let rawCode = error["code"] as? String,
            let message = error["message"] as? String
        else {
            return .failure(.malformedEnvelope("error envelope lacks code or message"))
        }
        guard ConfigProtocolErrorCode(rawValue: rawCode) != nil else {
            return .failure(.malformedEnvelope("unknown error code \(rawCode)"))
        }
        return .success(.protocolError(code: rawCode, message: message))
    }
}
