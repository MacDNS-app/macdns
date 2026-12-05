// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import SwiftUI

struct SecuritySection: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        SettingsPage(
            .security,
            lede: "Protects this Mac from DNS rebinding attacks and stops apps from bypassing your DNS rules."
        ) {
            SettingsGroup("Other Encrypted DNS") {
                SettingsRow(
                    "Block Other Encrypted DNS",
                    detail:
                        "Some apps send lookups through their own encrypted DNS and skip your blocklists. This blocks the common methods."
                ) {
                    SettingsSwitch(isOn: $viewModel.blockDohDotEnabled)
                }
                .help(
                    "Blocks every DNS over TLS (DoT) and DNS over QUIC (DoQ) connection, plus DNS over HTTPS (DoH) to well-known providers. DoH sent to an unknown server is not blocked."
                )
            }

            VStack(alignment: .leading, spacing: 8) {
                SettingsSectionHeader(
                    "DNS Rebinding Protection",
                    caption: "Blocks private and reserved IP addresses returned by public DNS"
                )
                .padding(.horizontal, 2)
                RebindingProtectionCard(viewModel: viewModel)
            }

            VStack(alignment: .leading, spacing: 8) {
                SettingsSectionHeader(
                    "Rebinding Domain Exceptions",
                    caption: "Domains allowed to resolve to private addresses (e.g. corp.example or *.plex.direct)"
                )
                .padding(.horizontal, 2)
                RebindingExceptionsCard(viewModel: viewModel)
                    .disabled(!viewModel.rebindingProtectionEnabled)
            }
        }
        .disabled(
            !viewModel.persistedStateAvailability.allowsConfigurationMutation
        )
        .requiresAgent(
            isActive: viewModel.agentInstalled,
            canTurnOn: viewModel.persistedStateAvailability.allowsUserEnable,
            onTurnOn: { viewModel.enableDNS() }
        )
    }
}

/// Global DNS rebinding protection switch and per-range toggles.
private struct RebindingProtectionCard: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        let ranges = RebindingRangeID.canonicalOrder
        SettingsCard {
            SettingsRow(
                "Block Private Addresses",
                detail:
                    "Strips selected private and reserved ranges from public DNS answers. Local Records and Forward Zones are never filtered."
            ) {
                SettingsSwitch(isOn: $viewModel.rebindingProtectionEnabled)
            }
            ForEach(ranges) { range in
                SettingsDivider()
                SettingsRow(range.displayName, detail: range.detail) {
                    SettingsSwitch(isOn: rangeBinding(for: range))
                }
                .disabled(!viewModel.rebindingProtectionEnabled)
                .opacity(viewModel.rebindingProtectionEnabled ? 1 : 0.5)
            }
        }
    }

    private func rangeBinding(for range: RebindingRangeID) -> Binding<Bool> {
        Binding(
            get: { viewModel.isRebindingRangeBlocked(range) },
            set: { viewModel.setRebindingRange(range, blocked: $0) }
        )
    }
}

/// Inline editable list of domains exempt from DNS rebinding filtering.
private struct RebindingExceptionsCard: View {
    @ObservedObject var viewModel: AppViewModel
    @State private var selection: UUID?
    @State private var edit = ListEditState()
    @State private var draftDomain = ""
    @State private var validationError: String?
    @FocusState private var domainFieldFocused: Bool

    var body: some View {
        SettingsCard {
            if viewModel.rebindingAllowedDomains.isEmpty && !edit.isAddingNew {
                EditableListEmptyState(
                    symbol: "network.badge.shield.half.filled",
                    message: "No domain exceptions yet",
                    onAdd: beginAdd
                )
            } else {
                EditableListColumnHeader {
                    Text("Domain")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                Divider()
                domainList
                Divider()
                EditableListBar(
                    note: EditableListBar.note(
                        count: viewModel.rebindingAllowedDomains.count,
                        active: viewModel.rebindingAllowedDomains.filter(\.enabled).count,
                        noun: "domain", plural: "domains"),
                    canRemove: selection != nil && !edit.isEditing,
                    onAdd: beginAdd,
                    onRemove: removeSelected
                )
            }
        }
        .opacity(viewModel.rebindingProtectionEnabled ? 1 : 0.5)
        .onDisappear { finishEditing() }
    }

    private var domainList: some View {
        ScrollViewReader { proxy in
            List(selection: $selection) {
                ForEach(viewModel.rebindingAllowedDomains) { entry in
                    HStack(spacing: 8) {
                        Text(entry.domain)
                            .font(.system(size: 13))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .opacity(entry.enabled ? 1.0 : 0.5)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        SettingsSwitch(isOn: enabledBinding(for: entry))
                            .frame(width: EditableListLayout.onColumnWidth)
                    }
                    .editableListRow()
                }
                if edit.isAddingNew {
                    editingRow
                        .editableListRow()
                        .id(EditableListLayout.newRowID)
                }
            }
            .editableListStyle(
                rows: viewModel.rebindingAllowedDomains.count + (edit.isAddingNew ? 1 : 0),
                editing: edit.isEditing
            )
            .onKeyPress(.space) {
                guard !edit.isEditing, let id = selection else { return .ignored }
                viewModel.toggleRebindingAllowedDomain(id: id)
                return .handled
            }
            .onDeleteCommand {
                guard !edit.isEditing else { return }
                removeSelected()
            }
            .onChange(of: edit) { _, newValue in
                if newValue.isAddingNew { proxy.scrollTo(EditableListLayout.newRowID) }
            }
            .onChange(of: viewModel.rebindingAllowedDomains) { _, domains in
                if let id = selection, !domains.contains(where: { $0.id == id }) { selection = nil }
            }
        }
    }

    private var editingRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                TextField("corp.example or *.plex.direct", text: $draftDomain)
                    .focused($domainFieldFocused)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: .infinity)
                EditableListSaveButton(canSave: canSave, onSave: save)
            }
            if let error = validationError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(Color.statusCritical)
            }
        }
        .onSubmit(save)
        .onExitCommand { finishEditing() }
        .onAppear { DispatchQueue.main.async { domainFieldFocused = true } }
        .onChange(of: draftDomain) { _, _ in validateDraft() }
    }

    private var canSave: Bool {
        !draftDomain.isEmpty && validationError == nil
    }

    private func enabledBinding(for entry: AllowedDomain) -> Binding<Bool> {
        Binding(
            get: { viewModel.rebindingAllowedDomains.first { $0.id == entry.id }?.enabled ?? false },
            set: { _ in viewModel.toggleRebindingAllowedDomain(id: entry.id) }
        )
    }

    private func beginAdd() {
        edit.beginAdd()
        draftDomain = ""
        validationError = nil
    }

    private func finishEditing() {
        edit.finish()
        validationError = nil
    }

    private func save() {
        guard validateDraft(), viewModel.addRebindingAllowedDomain(domain: draftDomain) else { return }
        finishEditing()
    }

    private func removeSelected() {
        guard let id = selection else { return }
        viewModel.removeRebindingAllowedDomain(id: id)
        selection = nil
    }

    @discardableResult
    private func validateDraft() -> Bool {
        DomainValidator.validateWithErrorBinding(draftDomain, errorBinding: &validationError)
    }
}

#Preview {
    SecuritySection(viewModel: AppViewModel())
}
