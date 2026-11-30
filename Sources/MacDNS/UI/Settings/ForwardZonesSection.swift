// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import SwiftUI

struct ForwardZonesSection: View {
    @ObservedObject var viewModel: AppViewModel
    @State private var selection: UUID?
    @State private var edit = ListEditState()
    @State private var draftDomain = ""
    @State private var draftServer = ""
    @State private var validationError: String?
    /// Why the last toggle or removal was refused, shown under the list.
    @State private var listError: String?
    @FocusState private var domainFieldFocused: Bool

    private let serverColumnWidth: CGFloat = 170

    var body: some View {
        SettingsPage(
            .forwardZones,
            lede: "Send private domains, such as your company's or your home lab's, to the DNS server that knows them."
        ) {
            SettingsCard {
                if viewModel.customZones.isEmpty && !edit.isAddingNew {
                    EditableListEmptyState(
                        symbol: "globe",
                        message: "No forward zones yet",
                        onAdd: beginAdd
                    )
                } else {
                    EditableListColumnHeader {
                        Text("Domain")
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text("DNS Server")
                            .frame(width: serverColumnWidth, alignment: .leading)
                    }
                    Divider()
                    zoneList
                    Divider()
                    EditableListBar(
                        note: EditableListBar.note(
                            count: viewModel.customZones.count,
                            active: viewModel.customZones.filter(\.enabled).count,
                            noun: "zone", plural: "zones", hint: "Double-click to edit"),
                        canRemove: selection != nil && !edit.isEditing,
                        onAdd: beginAdd,
                        onRemove: removeSelected
                    )
                    if let listError {
                        Text(listError)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .padding(.horizontal, 8)
                            .padding(.bottom, 5)
                    }
                }
            }
        }
        .onDisappear { finishEditing() }
        .disabled(
            !viewModel.persistedStateAvailability.allowsConfigurationMutation
        )
        .requiresAgent(
            isActive: viewModel.agentInstalled,
            canTurnOn: viewModel.persistedStateAvailability.allowsUserEnable,
            onTurnOn: { viewModel.enableDNS() }
        )
    }

    private var zoneList: some View {
        ScrollViewReader { proxy in
            List(selection: $selection) {
                ForEach(viewModel.customZones) { zone in
                    Group {
                        if edit.editingID == zone.id {
                            editingRow
                        } else {
                            zoneRow(zone)
                        }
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
                rows: viewModel.customZones.count + (edit.isAddingNew ? 1 : 0), editing: edit.isEditing
            )
            .contextMenu(forSelectionType: UUID.self, menu: { _ in }) { ids in
                if let id = ids.first { beginEdit(id) }
            }
            .onKeyPress(.return) {
                guard !edit.isEditing, let id = selection else { return .ignored }
                beginEdit(id)
                return .handled
            }
            .onKeyPress(.space) {
                guard !edit.isEditing, let id = selection,
                    let zone = viewModel.customZones.first(where: { $0.id == id }),
                    enableConflictMessage(for: zone) == nil
                else { return .ignored }
                enabledBinding(for: id).wrappedValue.toggle()
                return .handled
            }
            .onDeleteCommand {
                guard !edit.isEditing else { return }
                removeSelected()
            }
            .onChange(of: edit) { _, newValue in
                if newValue.isAddingNew { proxy.scrollTo(EditableListLayout.newRowID) }
            }
            .onChange(of: viewModel.customZones) { _, zones in
                if let id = edit.editingID, !zones.contains(where: { $0.id == id }) { finishEditing() }
                if let id = selection, !zones.contains(where: { $0.id == id }) { selection = nil }
            }
        }
    }

    private func zoneRow(_ zone: ForwardZone) -> some View {
        let conflict = enableConflictMessage(for: zone)
        return HStack(spacing: 8) {
            Group {
                Text(zone.domain)
                    .font(.system(size: 13))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading)
                EditableListValue(text: zone.forwardIP)
                    .frame(width: serverColumnWidth, alignment: .leading)
            }
            .opacity(zone.enabled ? 1.0 : (conflict != nil ? 0.3 : 0.5))
            SettingsSwitch(isOn: enabledBinding(for: zone.id))
                .disabled(conflict != nil)
                .frame(width: EditableListLayout.onColumnWidth)
        }
        .help(conflict ?? "")
    }

    private var editingRow: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                TextField("example.local", text: $draftDomain)
                    .focused($domainFieldFocused)
                    .frame(maxWidth: .infinity)
                TextField("8.8.8.8", text: $draftServer)
                    .frame(width: serverColumnWidth)
                EditableListSaveButton(canSave: canSave, onSave: save)
            }
            .textFieldStyle(.roundedBorder)
            if let error = validationError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .onSubmit(save)
        .onExitCommand { finishEditing() }
        // The field is not focusable until the row is in the window.
        .onAppear { DispatchQueue.main.async { domainFieldFocused = true } }
        .onChange(of: draftDomain) { _, _ in validateDraft() }
        .onChange(of: draftServer) { _, _ in validateDraft() }
    }

    private var canSave: Bool {
        !draftDomain.isEmpty && !draftServer.isEmpty && validationError == nil
    }

    /// Non-nil only for a disabled zone the save gate would refuse once on, so it cannot be turned on.
    private func enableConflictMessage(for zone: ForwardZone) -> String? {
        guard !zone.enabled else { return nil }
        var enabled = zone
        enabled.enabled = true
        return DomainValidator.zoneListRejection(saving: enabled, in: viewModel.customZones)
    }

    private func enabledBinding(for id: UUID) -> Binding<Bool> {
        Binding(
            get: { viewModel.customZones.first { $0.id == id }?.enabled ?? false },
            set: { newValue in
                guard let index = viewModel.customZones.firstIndex(where: { $0.id == id }) else { return }
                var zones = viewModel.customZones
                zones[index].enabled = newValue
                listError = viewModel.applyPolicyEdit(zones: zones)
            }
        )
    }

    private func beginAdd() {
        edit.beginAdd()
        draftDomain = ""
        draftServer = ""
        validationError = nil
    }

    private func beginEdit(_ id: UUID) {
        guard edit.editingID != id,
            let zone = viewModel.customZones.first(where: { $0.id == id })
        else { return }
        edit.beginEdit(id)
        // The blue selection would sit behind the fields and the save button.
        selection = nil
        draftDomain = zone.domain
        draftServer = zone.forwardIP
        validationError = nil
    }

    private func finishEditing() {
        if let id = edit.editingID { selection = id }
        edit.finish()
        validationError = nil
    }

    /// A refused save keeps the editor open with the reason.
    private func save() {
        guard validateDraft(), let zone = draftZone else { return }
        var zones = viewModel.customZones
        let isNew: Bool
        if let index = zones.firstIndex(where: { $0.id == zone.id }) {
            zones[index] = zone
            isNew = false
        } else {
            zones.append(zone)
            isNew = true
        }
        if let rejection = viewModel.applyPolicyEdit(zones: zones) {
            validationError = rejection
            return
        }
        if isNew { selection = zone.id }
        finishEditing()
    }

    /// The zone the draft saves: the edited row with the draft's fields, or a
    /// new enabled zone.
    private var draftZone: ForwardZone? {
        if let id = edit.editingID {
            guard var zone = viewModel.customZones.first(where: { $0.id == id }) else { return nil }
            zone.domain = draftDomain
            zone.forwardIP = draftServer
            return zone
        }
        return edit.isAddingNew ? ForwardZone(domain: draftDomain, forwardIP: draftServer) : nil
    }

    private func removeSelected() {
        guard let id = selection else { return }
        listError = viewModel.applyPolicyEdit(zones: viewModel.customZones.filter { $0.id != id })
        if listError == nil { selection = nil }
    }

    @discardableResult
    private func validateDraft() -> Bool {
        guard
            DomainValidator.validateForwardZoneWithErrorBinding(
                draftDomain, errorBinding: &validationError
            )
        else {
            return false
        }
        guard
            DomainValidator.validateIPWithErrorBinding(
                draftServer, errorBinding: &validationError
            )
        else {
            return false
        }
        // The field checks see one zone. The save gate also refuses a second
        // enabled zone with the same canonical apex (`a.example`, `Ａ.example`).
        if let zone = draftZone,
            let rejection = DomainValidator.zoneListRejection(saving: zone, in: viewModel.customZones)
        {
            validationError = rejection
            return false
        }
        return true
    }
}

#Preview {
    ForwardZonesSection(viewModel: AppViewModel())
}
