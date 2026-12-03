// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// `dns_agent_eval_json`, the stateless Agent decisions the App asks for. It needs
/// no engine handle, so the App calls it without an Agent.
enum AgentEvalBindings {
    /// Runs one Agent decision op.
    static func eval(
        meta: Data,
        dylib: CoreDylib = .shared
    ) -> Result<CoreEvalEnvelope, ConfigBindingsError> {
        CoreSymbols.bind(from: dylib) { core throws(ConfigBindingsError) in
            try CoreJSONExport<CoreEvalJsonFn>(
                call: core.sym("dns_agent_eval_json"),
                release: core.sym("dns_agent_free_json")
            )
        }
        .flatMap { $0.eval(meta: meta) }
    }
}
