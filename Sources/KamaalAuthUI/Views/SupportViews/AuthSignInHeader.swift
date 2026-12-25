import SwiftUI

struct AuthSignInHeader<Logo: View>: View {
    let mode: AuthSignInScreenModel.Mode
    let configuration: KamaalAuthConfiguration

    let logo: Logo

    var body: some View {
        VStack(spacing: 8) {
            logo
            Text(configuration.title).font(.largeTitle.bold())
            Text(mode == .login ? configuration.signInSubtitle : configuration.signUpSubtitle).foregroundStyle(
                .secondary)
        }
    }
}

struct AuthDefaultLogo: View {
    var body: some View {
        Image(systemName: "person.crop.circle.badge.checkmark").font(.system(size: 52)).foregroundStyle(.tint)
    }
}
