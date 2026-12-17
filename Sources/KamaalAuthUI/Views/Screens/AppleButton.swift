import AuthenticationServices
import CryptoKit
import KamaalAuthClient
import SwiftUI

struct AppleButton: View {
    @Environment(KamaalAuth.self) private var auth
    @Environment(\.colorScheme) private var scheme
    @State private var nonce: String?
    @State private var failed = false
    @State private var busy = false

    static func shouldShowFailure(_ error: any Error) -> Bool {
        (error as? ASAuthorizationError)?.code != .canceled
    }

    var body: some View {
        SignInWithAppleButton(.signIn) { request in
            failed = false
            let value = UUID().uuidString
            nonce = value
            request.nonce = SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
            request.requestedScopes = [.email, .fullName]
        } onCompletion: { result in
            defer { nonce = nil }

            switch result {
            case .failure(let error): failed = Self.shouldShowFailure(error)
            case .success(let authorization):
                guard let nonce, let apple = authorization.credential as? ASAuthorizationAppleIDCredential,
                    let data = apple.identityToken, let token = String(data: data, encoding: .utf8)
                else {
                    failed = true
                    return
                }

                let payload = AppleSignInPayload(identityToken: token, nonce: nonce, name: apple.fullName?.formatted())
                busy = true
                Task {
                    defer { busy = false }
                    if case .failure = await auth.signInWithApple(payload) { failed = true }
                }
            }
        }
        .signInWithAppleButtonStyle(scheme == .dark ? .white : .black)
        .frame(height: 48).disabled(busy)

        if busy { ProgressView() }
        if failed { Text("Couldn’t sign in with Apple. Try again.", bundle: .module).foregroundStyle(.red) }
    }
}
