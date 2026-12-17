import Foundation

public enum SignInMethod: String, Codable, Hashable, Sendable {
    case email
    case apple
}

public struct AppleSignInPayload: Hashable, Sendable {
    public let identityToken: String
    public let nonce: String
    public let name: String?

    public init(identityToken: String, nonce: String, name: String? = nil) {
        self.identityToken = identityToken
        self.nonce = nonce
        self.name = name
    }
}

extension AuthRequestHooks {
    public func signInMethods() async -> AuthRequestOutcome<[SignInMethod]> { .success([.email]) }

    public func signInWithApple(_ payload: AppleSignInPayload) async -> AuthRequestOutcome<AuthCredentialHeaders> {
        .failure(.init(status: 501))
    }
}

extension KamaalAuthClient {
    public func signInMethods() async -> AuthRequestOutcome<[SignInMethod]> { .success([.email]) }

    public func signInWithApple(_ payload: AppleSignInPayload) async -> Result<Void, SignInErrors> {
        .failure(.sessionUnavailable)
    }

    public var policyRejections: AsyncStream<[SignInMethod]> { AsyncStream { $0.finish() } }

    public func clearLocalCredentials() async { _ = await signOut() }
}
