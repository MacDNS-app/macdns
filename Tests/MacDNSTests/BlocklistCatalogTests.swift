// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// How `BlocklistSettings` applies the core's catalog. The catalog itself is
/// pinned in `macdns-config` (`blocklist_catalog::tests`).
final class BlocklistCatalogTests: XCTestCase {
    private var catalog: BlocklistCatalog { PolicyMetadata.current.blocklistCatalog }

    func testEveryLevelACategoryOffersReadsBackAfterItIsSet() {
        for category in BlocklistCategory.allCases {
            for level in CategoryLevel.availableLevels(for: category) {
                var settings = BlocklistSettings(categories: [])
                settings.setLevel(level, for: category)
                XCTAssertEqual(settings.level(for: category), level, "\(category) \(level)")
                let entries = settings.categories.filter { $0.identifier == category.identifier }
                XCTAssertEqual(entries.count, level == .disabled ? 0 : 1, "\(category) \(level)")
            }
        }
    }

    func testSettingALevelWritesTheCatalogEntry() throws {
        var settings = BlocklistSettings(categories: [])
        settings.setLevel(.proPlus, for: .adsTracking)

        let row = try XCTUnwrap(catalog.level(.proPlus, of: .adsTracking))
        XCTAssertEqual(
            settings.categories,
            [CategoryConfig(name: row.entryName, identifier: "ads_tracking", level: row.listId)])
    }

    /// A level the catalog does not offer for the category leaves it off
    /// instead of writing an entry no list matches.
    func testALevelTheCategoryDoesNotOfferLeavesItOff() {
        XCTAssertFalse(CategoryLevel.availableLevels(for: .adultContent).contains(.ultimate))
        var settings = BlocklistSettings(categories: [])
        settings.setLevel(.ultimate, for: .adultContent)

        XCTAssertTrue(settings.categories.isEmpty)
    }

    func testAListIdTheCategoryDoesNotOwnReadsAsDisabled() {
        let settings = BlocklistSettings(categories: [
            CategoryConfig(name: "Gambling", identifier: "gambling", level: "tif")
        ])

        XCTAssertEqual(settings.level(for: .gambling), .disabled)
    }

    func testFreshInstallProfileIsEachCategorysDefaultLevel() {
        let settings = BlocklistSettings()

        for entry in catalog.categories {
            XCTAssertEqual(settings.level(for: entry.category), entry.defaultLevel, "\(entry.category)")
        }
        XCTAssertEqual(
            settings.categories.map(\.identifier),
            catalog.categories.filter { $0.defaultLevel != .disabled }.map(\.category.identifier))
    }

    func testHistoryTagsMatchExactly() {
        XCTAssertEqual(catalog.category(tag: "misc"), .miscellaneous)
        XCTAssertNil(catalog.category(tag: "misc_pro"))
        XCTAssertNil(catalog.category(tag: "Miscellaneous"))
    }
}
