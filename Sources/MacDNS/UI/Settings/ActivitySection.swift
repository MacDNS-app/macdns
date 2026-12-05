// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import SwiftUI

struct ActivitySection: View {
    @ObservedObject var viewModel: AppViewModel
    var onNavigate: (SettingsSection) -> Void = { _ in }
    @State private var showClearConfirmation = false
    @State private var showSuccessBanner = false
    @State private var successMessage = ""
    @State private var bannerGeneration = 0

    struct ReloadKey: Hashable {
        let range: QueryHistoryRange
        let clears: Int
        let category: BlockedCategory?

        init(range: QueryHistoryRange, clears: Int, category: BlockedCategory? = nil) {
            self.range = range
            self.clears = clears
            self.category = category
        }
    }

    private var reloadKey: ReloadKey {
        ReloadKey(
            range: viewModel.activityRange,
            clears: viewModel.queryHistoryClear.finishedCount,
            category: viewModel.activityCategory
        )
    }

    private var filteredStats: [BlockedDomain] {
        let filtered = viewModel.blocklistStats.filter { stat in
            viewModel.activityCategory.map { stat.category == $0 } ?? true
        }
        return filtered.sorted {
            $0.blockCount != $1.blockCount ? $0.blockCount > $1.blockCount : $0.domain < $1.domain
        }
    }

    var body: some View {
        let stats = filteredStats
        let summary = ActivitySummary(domains: stats)
        ZStack(alignment: .top) {
            SettingsPage(.activity) {
                HStack {
                    Spacer()
                    QueryHistoryRangePicker(range: $viewModel.activityRange)
                }
                .padding(.bottom, -10)

                HStack(alignment: .top, spacing: 10) {
                    SettingsFigureTile(
                        title: "Blocked Domains", value: summary.domainCount.formatted(), caption: "in the top 100")
                    SettingsFigureTile(
                        title: "Total Blocks", value: summary.totalBlocks.formatted(), caption: "across these domains")
                    SettingsFigureTile(
                        title: "Top Category", value: summary.topCategory?.name ?? "—", caption: "by blocks",
                        compact: true)
                }
                .fixedSize(horizontal: false, vertical: true)

                SettingsGroup("Top Blocked Domains") {
                    toolbar
                } content: {
                    if let issue = viewModel.blocklistStatsIssue {
                        QueryHistoryIssueView(load: issue, onOpenAdvanced: { onNavigate(.advanced) })
                    } else if viewModel.isLoadingStats && stats.isEmpty {
                        ProgressView()
                            .frame(maxWidth: .infinity, minHeight: 140)
                    } else if stats.isEmpty {
                        EditableListEmptyState(
                            symbol: "chart.bar.fill",
                            message: "Nothing blocked in the last \(viewModel.activityRange.periodName)", onAdd: nil)
                    } else {
                        ActivityBlockedDomainList(
                            stats: stats,
                            canAllow: viewModel.persistedStateAvailability.allowsConfigurationMutation,
                            rebindingStatus: { stat in
                                stat.category == .rebinding
                                    ? viewModel.rebindingAllowStatus(for: stat.domain, blockRule: stat.matchedRule)
                                    : nil
                            },
                            onAllow: allow
                        )
                    }
                }
            }
            .requiresAgent(
                isActive: viewModel.agentInstalled,
                canTurnOn: viewModel.persistedStateAvailability.allowsUserEnable,
                onTurnOn: { viewModel.enableDNS() }
            )
            .clearHistoryConfirmation(isPresented: $showClearConfirmation, viewModel: viewModel)
            .background {
                if viewModel.agentInstalled {
                    QueriesRefreshTasks(reloadKey: reloadKey, interval: .seconds(60)) { automatic in
                        await viewModel.refreshBlocklistStats(isAutomatic: automatic)
                    }
                }
            }

            if showSuccessBanner {
                ActivitySuccessBanner(message: successMessage) {
                    withAnimation { showSuccessBanner = false }
                }
                .transition(.move(edge: .top).combined(with: .opacity))
                .zIndex(1)
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 8) {
            Picker("Filter", selection: $viewModel.activityCategory) {
                Text("All Categories").tag(nil as BlockedCategory?)
                ForEach(BlockedCategory.allCases, id: \.self) { category in
                    Text(category.name).tag(category as BlockedCategory?)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .buttonStyle(.borderless)
            .fixedSize()

            Button(action: { viewModel.loadBlocklistStats() }) {
                if viewModel.isLoadingStats {
                    ProgressView()
                        .scaleEffect(0.5)
                        .frame(width: 16, height: 16)
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .buttonStyle(.borderless)
            .help("Refresh statistics")

            Button("Clear") { showClearConfirmation = true }
                .disabled(viewModel.blocklistStats.isEmpty || viewModel.queryHistoryClear.isClearing)
                .help("Delete all lookup history on this Mac")
        }
    }

    private func allow(_ stat: BlockedDomain) {
        switch stat.category {
        case .rebinding:
            let status = viewModel.rebindingAllowStatus(for: stat.domain, blockRule: stat.matchedRule)
            let domainToAllow = status.nextDomainToAllow ?? stat.domain
            guard !status.isCovered, viewModel.addRebindingAllowedDomain(domain: domainToAllow) else { return }
            let updated = viewModel.rebindingAllowStatus(for: stat.domain, blockRule: stat.matchedRule)
            if let remainingTarget = updated.nextDomainToAllow, !updated.isCovered {
                successMessage = "'\(domainToAllow)' allowed. Also allow target '\(remainingTarget)' to unblock."
            } else {
                successMessage = "'\(domainToAllow)' allowed for private addresses"
            }
        case .blocklist:
            // matchedRule is the actual blocklist rule, which may be a parent of the domain.
            let ruleToAllow = stat.matchedRule
            guard !ruleToAllow.isEmpty, viewModel.addToAllowlist(domain: ruleToAllow) else { return }
            successMessage = "'\(ruleToAllow)' added to allowlist"
        }
        bannerGeneration += 1
        let generation = bannerGeneration
        withAnimation(.spring(response: 0.3, dampingFraction: 0.7)) {
            showSuccessBanner = true
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + UIConstants.bannerDuration) {
            guard generation == bannerGeneration else { return }
            withAnimation {
                showSuccessBanner = false
            }
        }
    }
}

struct ActivityBlockedDomainList: View {
    let stats: [BlockedDomain]
    let canAllow: Bool
    var rebindingStatus: (BlockedDomain) -> RebindingPolicyBridge.DomainStatus? = { _ in nil }
    let onAllow: (BlockedDomain) -> Void

    var body: some View {
        let maxCount = stats.map(\.blockCount).max() ?? 0
        // Key by stable rowKey (domain + category), not BlockedDomain.id (a fresh UUID per fetch),
        // so refreshes update rows in place instead of recreating AppKit buttons and leaking
        // NSKeyValueDependency entries on macOS.
        ForEach(Array(stats.enumerated()), id: \.element.rowKey) { index, stat in
            if index > 0 {
                SettingsDivider()
            }
            ActivityRow(
                stat: stat,
                maxCount: maxCount,
                canAllow: canAllow,
                rebindingStatus: rebindingStatus(stat),
                onAllow: { onAllow(stat) }
            )
        }
    }
}

struct SettingsFigureTile: View {
    let title: String
    let value: String
    let caption: String
    var compact = false

    var body: some View {
        SettingsCard {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 11))
                    .foregroundStyle(Color.settingsSecondaryText)
                Text(value)
                    .font(.system(size: compact ? 15 : 20, weight: .bold).monospacedDigit())
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
                    .frame(height: 24, alignment: .bottomLeading)
                Text(caption)
                    .font(.system(size: 11))
                    .foregroundStyle(Color.settingsTertiaryText)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 11)
            // Fills the row's height, so tiles side by side match the tallest.
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }
}

private struct ActivityRow: View {
    let stat: BlockedDomain
    let maxCount: Int
    let canAllow: Bool
    var rebindingStatus: RebindingPolicyBridge.DomainStatus? = nil
    let onAllow: () -> Void

    private var barFraction: CGFloat {
        guard maxCount > 0 else { return 0 }
        return CGFloat(stat.blockCount) / CGFloat(maxCount)
    }

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 5) {
                    Text(stat.domain)
                        .font(.system(size: 13))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .onTapGesture { Clipboard.copy(stat.domain) }

                    if stat.category == .rebinding {
                        if !stat.matchedRule.isEmpty {
                            Text(stat.matchedRule)
                                .font(.system(size: 11).monospacedDigit())
                                .foregroundStyle(Color.settingsSecondaryText)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    } else if !stat.matchedRule.isEmpty && stat.domain != stat.matchedRule {
                        Image(systemName: "arrow.up.right")
                            .font(.system(size: 8, weight: .bold))
                            .foregroundStyle(Color.settingsSecondaryText)
                    }
                }
                .help(rowHelp)

                GeometryReader { geometry in
                    ZStack(alignment: .leading) {
                        Capsule().fill(Color.settingsSubtleFill)
                        Capsule()
                            .fill(Color.brandControl.opacity(0.75))
                            .frame(width: max(geometry.size.width * barFraction, 3))
                    }
                }
                .frame(height: 3)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Text(stat.category.name)
                .font(.system(size: 11))
                .foregroundStyle(Color.settingsSecondaryText)
                .lineLimit(1)
                .frame(width: 128, alignment: .trailing)

            Text(stat.blockCount.formatted())
                .font(.system(size: 13, weight: .semibold).monospacedDigit())
                .frame(width: 54, alignment: .trailing)

            if stat.category == .rebinding || !stat.matchedRule.isEmpty {
                Button(allowButtonLabel, action: onAllow)
                    .disabled(!canAllow || (stat.category == .rebinding && rebindingStatus?.isCovered == true))
                    .help(allowHelp)
            }
        }
        .padding(.horizontal, SettingsMetrics.rowHorizontalPadding)
        .padding(.vertical, 9)
    }

    private var allowButtonLabel: String {
        guard stat.category == .rebinding, let status = rebindingStatus else {
            return "Allow"
        }
        if status.isCovered {
            return "Allowed"
        }
        if let next = status.nextDomainToAllow, next != stat.domain {
            return "Allow Target"
        }
        return "Allow"
    }

    private var rowHelp: String {
        if stat.category == .rebinding {
            return stat.matchedRule.isEmpty
                ? "Blocked by Rebinding Protection"
                : "Private address blocked: \(stat.matchedRule)"
        }
        if stat.matchedRule.isEmpty {
            return "Blocked: \(stat.domain)"
        }
        return stat.domain != stat.matchedRule
            ? "Blocked parent: \(stat.matchedRule)"
            : "Blocked: \(stat.domain)"
    }

    private var allowHelp: String {
        if stat.category == .rebinding {
            if let status = rebindingStatus, !status.isCovered,
                let next = status.nextDomainToAllow, next != stat.domain
            {
                return "Add '\(next)' to DNS Rebinding domain exceptions (target of '\(stat.domain)')"
            }
            return "Add '\(stat.domain)' to DNS Rebinding domain exceptions"
        }
        return "Add '\(stat.matchedRule)' to allowlist"
    }
}

private struct ActivitySuccessBanner: View {
    let message: String
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(.green)
                .font(.system(size: 16))

            Text(message)
                .font(.system(size: 13))
                .foregroundStyle(.primary)

            Spacer()

            Button(action: onDismiss) {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(Color.settingsSecondaryText)
                    .font(.system(size: 14))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.green.opacity(0.18))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.green.opacity(0.4), lineWidth: 1)
                )
        )
        .shadow(color: .black.opacity(0.1), radius: 4, x: 0, y: 2)
        .padding(.horizontal, 16)
        .padding(.top, 16)
    }
}
