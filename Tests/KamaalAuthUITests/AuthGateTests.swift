import KamaalAuthClient
import SwiftUI
import Testing

@testable import KamaalAuthUI

@Suite("Auth Gate Tests")
@MainActor
struct AuthGateTests {
    @Test
    func `Builds custom branding only when the header requests it`() {
        var builds = 0
        @MainActor func makeLogo() -> some View {
            builds += 1
            return Label("App", systemImage: "star")
        }

        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(), configuration: .init(appName: "App"),
            cachedSessionStore: CachedUserSessionStoreSpy())
        _ = Text("Signed in").kamaalAuth(auth) { makeLogo() }

        #expect(builds == 0)
    }
}
