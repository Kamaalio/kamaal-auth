import KamaalAuthClient
import SwiftUI
import Testing

@testable import KamaalAuthUI

@Suite("Auth Sign In Screen Snapshot Tests")
@MainActor
struct AuthSignInScreenSnapshotTests {
    @Test
    func `Renders Apple sign in`() async {
        await snapshot([.apple], testName: #function)
    }

    @Test
    func `Renders both sign in methods`() async {
        await snapshot([.email, .apple], testName: #function)
    }

    private func snapshot(_ methods: [SignInMethod], testName: String) async {
        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(methods: methods),
            configuration: .init(appName: "App", storageNamespace: testName),
            cachedSessionStore: CachedUserSessionStoreSpy())
        await assertScreenSnapshot(testName: testName) { Text("Signed in").kamaalAuth(auth) }
    }

    @Test
    func `Renders the sign in screen`() async {
        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(), configuration: configuration,
            cachedSessionStore: CachedUserSessionStoreSpy())
        await assertScreenSnapshot(testName: #function) { Text("Signed in").kamaalAuth(auth) }
    }

    @Test
    func `Renders the signed in screen after signing up`() async {
        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(), configuration: configuration,
            cachedSessionStore: CachedUserSessionStoreSpy())
        _ = await auth.signUp(name: "Jane Doe", email: "jane@example.com", password: "Password123!")
        #expect(auth.isLoggedIn)
        await assertScreenSnapshot(testName: #function) { Text("Signed in").kamaalAuth(auth) }
    }

    @Test
    func `Renders the retry screen when session restoration is unavailable`() async throws {
        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(outcome: .serverUnavailable, hasValidCredentials: true),
            configuration: configuration,
            cachedSessionStore: CachedUserSessionStoreSpy(),
            waitBeforeSessionRetry: { _ in })
        await yield(until: { auth.canRetrySessionRestore })
        try #require(auth.canRetrySessionRestore)
        await assertScreenSnapshot(testName: #function) { Text("Signed in").kamaalAuth(auth) }
    }

    @Test
    func `Renders the email verification screen`() async throws {
        let configuration = KamaalAuthConfiguration(appName: "App", allowsResendingVerificationEmail: true)
        let auth = KamaalAuth(
            client: PreviewKamaalAuthClient(outcome: .verificationRequired),
            configuration: configuration,
            cachedSessionStore: CachedUserSessionStoreSpy())
        let model = AuthSignInScreenModel(configuration: configuration)
        model.mode = .signUp
        model.name = "Jane Doe"
        model.email = "jane@example.com"
        model.verifyEmail = model.email
        model.password = "Password123!"
        model.verifyPassword = model.password

        await model.submit(using: auth)
        try #require(model.pendingEmail == model.email)

        await assertScreenSnapshot(testName: #function) {
            NavigationStack { AuthSignInScreen(model: model) }.environment(auth)
        }
    }

    private var configuration: KamaalAuthConfiguration { .init(appName: "App") }
}
