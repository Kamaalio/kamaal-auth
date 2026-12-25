import KamaalUI
import SwiftUI

extension View {
    /// Presents the shared authentication screen until `auth` has loaded a session.
    ///
    /// - Example:
    ///   ```swift
    ///   Text("Signed in").kamaalAuth(auth)
    ///   ```
    public func kamaalAuth(_ auth: KamaalAuth) -> some View { kamaalAuth(auth) { AuthDefaultLogo() } }

    /// Presents the authentication flow with a custom logo above the sign-in and sign-up titles.
    ///
    /// Omit the trailing closure to show the default tinted SF Symbol. To customize
    /// both screens, build and style the logo in the closure. For an asset in a
    /// Swift package, use `Image("AppLogo", bundle: .module)` in the target that owns it.
    ///
    /// - Example:
    ///   ```swift
    ///   Text("Signed in").kamaalAuth(auth) {
    ///       Image("AppLogo")
    ///           .renderingMode(.original)
    ///           .resizable()
    ///           .scaledToFit()
    ///           .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    ///           .frame(width: 72, height: 72)
    ///           .accessibilityHidden(true)
    ///   }
    ///   ```
    public func kamaalAuth<Logo: View>(
        _ auth: KamaalAuth, @ViewBuilder logo: @escaping @MainActor () -> Logo
    ) -> some View {
        modifier(KamaalAuthEnvironmentModifier(auth: auth, logo: logo))
    }
}

private struct KamaalAuthEnvironmentModifier<Logo: View>: ViewModifier {
    @State private var auth: KamaalAuth

    private let logo: @MainActor () -> Logo

    init(auth: KamaalAuth, logo: @escaping @MainActor () -> Logo) {
        self.auth = auth
        self.logo = logo
    }

    func body(content: Content) -> some View {
        KJustStack {
            if auth.initiallyValidatingToken {
                ProgressView()
            } else if auth.canRetrySessionRestore {
                VStack(spacing: 12) {
                    Text(KamaalAuthOperationError.serverUnavailable.message)
                    Button {
                        Task { await auth.retrySessionRestore() }
                    } label: {
                        Text("Try Again", bundle: .module)
                    }
                }
                .multilineTextAlignment(.center)
                .padding()
            } else if !auth.isLoggedIn {
                NavigationStack {
                    AuthSignInScreen(model: AuthSignInScreenModel(configuration: auth.configuration), logo: logo)
                }
            } else {
                content
            }
        }
        .environment(auth)
    }
}
