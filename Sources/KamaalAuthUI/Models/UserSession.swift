import Foundation
import KamaalAuthClient
import KamaalAuthCore

/// The minimal authenticated user data displayed by the auth UI.
///
/// - Example:
///   ```swift
///   let session = UserSession(name: "Jane Doe", email: "jane@example.com", expiresAt: .distantFuture)
///   ```
public struct UserSession: Hashable, Codable, Expirable, Sendable {
    /// The authenticated person's display name.
    public let name: String
    /// The authenticated person's email address.
    public let email: String
    /// The date when the authenticated session expires.
    public let expiresAt: Date

    // Arbitrary app fields belong to the live session only. Keep the existing cache format.
    public private(set) var signInMethod: SignInMethod?
    private var extras: [String: AuthJSONValue] = [:]

    private enum CodingKeys: String, CodingKey {
        case name, email, expiresAt, signInMethod
    }

    /// Creates session data for the authenticated person.
    ///
    /// - Example:
    ///   ```swift
    ///   let session = UserSession(name: "Jane Doe", email: "jane@example.com", expiresAt: .distantFuture)
    ///   ```
    public init(name: String, email: String, expiresAt: Date) {
        self.name = name
        self.email = email
        self.expiresAt = expiresAt
    }

    init(_ session: AuthSession) {
        self.init(name: session.name, email: session.email, expiresAt: session.expiresAt)
        signInMethod = session.signInMethod
        extras = session.extras
    }

    /// Decodes app-specific fields on a live session. Returns nil when no fields are
    /// available, including after a cache restore. Invalid fields throw a decoding error.
    public func decodeExtras<T: Decodable>(as type: T.Type = T.self) throws -> T? {
        guard !extras.isEmpty else { return nil }

        return try extras.decodeSessionExtras(as: type)
    }
}
