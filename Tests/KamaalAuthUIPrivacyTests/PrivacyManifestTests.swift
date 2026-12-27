import Foundation
import Testing

@testable import KamaalAuthUI

struct PrivacyManifestTests {
    @Test
    func `Packaged manifest declares the UserDefaults reason`() throws {
        let url = try #require(Bundle.module.url(forResource: "PrivacyInfo", withExtension: "xcprivacy"))
        let plist = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil)
        let manifest = try #require(plist as? [String: Any])
        let entries = try #require(manifest["NSPrivacyAccessedAPITypes"] as? [[String: Any]])
        let defaults = entries.filter {
            $0["NSPrivacyAccessedAPIType"] as? String == "NSPrivacyAccessedAPICategoryUserDefaults"
        }
        #expect(defaults.count == 1)
        let entry = try #require(defaults.first)
        let reasons = try #require(entry["NSPrivacyAccessedAPITypeReasons"] as? [String])
        #expect(reasons == ["CA92.1"])
    }
}
