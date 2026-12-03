// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// `dns_license_eval_json`, the license ABI of `libmacdns_resolver.dylib`. The export works
/// while the resolver is stopped.
enum LicenseBindings {
    /// Runs one license op. Every verification failure, policy denial, clock
    /// distrust, or store error travels inside `.ok(data:)`.
    static func eval(
        meta: Data,
        dylib: CoreDylib = .shared
    ) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            try CoreJSONExport<CoreEvalJsonFn>(
                call: core.sym("dns_license_eval_json"),
                release: core.sym("dns_license_free_json")
            )
        }
        .flatMap { $0.eval(meta: meta) }
    }
}
