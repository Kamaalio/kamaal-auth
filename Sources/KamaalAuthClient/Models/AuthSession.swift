//
//  AuthSession.swift
//  KamaalAuth
//

import Foundation
import KamaalAuthCore

/// The signed-in user, as far as this package is concerned.
///
/// Fields the package does not model are preserved verbatim in ``extras``, so an app can carry its own per-user state
/// (a preferred currency, a feature flag) through the shared session without this package knowing about it.
public struct AuthSession: Hashable, Codable, Sendable, Expirable {
    public let signInMethod: SignInMethod?
    public let id: String
    public let name: String
    public let email: String
    public let emailVerified: Bool
    public let createdAt: Date
    public let expiresAt: Date
    public let extras: [String: AuthJSONValue]

    public init(
        id: String,
        name: String,
        email: String,
        emailVerified: Bool,
        createdAt: Date,
        expiresAt: Date,
        signInMethod: SignInMethod? = nil, extras: [String: AuthJSONValue] = [:]
    ) {
        self.signInMethod = signInMethod
        self.id = id
        self.name = name
        self.email = email
        self.emailVerified = emailVerified
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.extras = extras
    }

    /// Encodes an app-specific model for the session initializer's `extras` argument.
    /// The model must encode as a JSON object. Its coding keys are preserved.
    ///
    /// - Example:
    ///   ```swift
    ///   let extras = try AuthSession.encodeExtras(preferences)
    ///   ```
    public static func encodeExtras(_ model: some Encodable) throws -> [String: AuthJSONValue] {
        try transcodeExtras(model, as: [String: AuthJSONValue].self)
    }

    /// Decodes the app-specific user fields into a type of the app's choosing.
    public func decodeExtras<T: Decodable>(as type: T.Type = T.self) throws -> T {
        try extras.decodeSessionExtras(as: type)
    }

    public func extra(_ key: String) -> AuthJSONValue? {
        extras[key]
    }

    fileprivate static func transcodeExtras<T: Decodable>(_ value: some Encodable, as type: T.Type) throws -> T {
        let data = try JSONEncoder().encode(value)

        return try JSONDecoder().decode(type, from: data)
    }
}

extension Dictionary where Key == String, Value == AuthJSONValue {
    package func decodeSessionExtras<T: Decodable>(as type: T.Type) throws -> T {
        try AuthSession.transcodeExtras(self, as: type)
    }
}
