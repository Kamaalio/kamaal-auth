# Set up Sign in with Apple

This guide covers native iOS and macOS apps using KamaalAuth, the Hono router and an app-owned authentication
provider. You can release the client while email remains the default and enable Apple later from the server.

## 1. Configure each Apple target

1. In Xcode, select your project and the app target. Open **Signing & Capabilities**.
2. Select your development team and copy the bundle identifier. Repeat for each target and build configuration
   you intend to support. Keep development identifiers out of the production server configuration.
3. Choose **+ Capability**, search for **Sign in with Apple**, and add it. With automatic signing, Xcode
   also updates the App ID. For manual signing, enable the capability on the matching identifier in
   [Apple Developer](https://developer.apple.com/account/resources/identifiers/list) and refresh the provisioning profile.
4. If iOS and macOS have different App IDs and share accounts, configure the primary App ID and
   [group the related App IDs](https://developer.apple.com/help/account/capabilities/group-apps-for-sign-in-with-apple/)
   before users enroll.
5. Check each signed target against [Apple’s Xcode instructions](https://developer.apple.com/documentation/xcode/configuring-sign-in-with-apple).

KamaalAuth verifies native identity tokens using Apple’s public keys. This flow uses bundle IDs as audiences.
A web redirect, Services ID and private signing key are unnecessary for this verification step.

## 2. Prepare session storage and the Apple hook

1. Store the method on each session. Set `signInMethod` to `SignInMethod.Email` or `SignInMethod.Apple`
   from the server operation that authenticated the user. Never infer the method from the user’s linked accounts.
2. Return the stored method from `getSession` and include it as the signed `signInMethod` JWT claim on
   issuance and refresh. Use the same session credential for `getSession` and `issueToken`.
   Omitted or empty configuration defaults to email. Email-only servers accept missing or null legacy
   methods. Omit the claim when the session has no method.
   The sign-up and sign-in hooks receive the allowed set as their third argument. For a mixed policy,
   persist that set as `signInMethods` at sign-in. Return it on the session
   from `getSession` and copy it into the signed JWT. Never rebuild it from current settings during refresh.
   Core compares sets regardless of order. Adding or removing a method requires a new login. Without a
   stored set, a marked session is treated as having been issued under its method alone.
3. Implement `hooks.signInWithApple(context, identity)`. Core checks the signature, issuer, audience,
   expiration and SHA-256 nonce [before passing the identity to the hook](https://developer.apple.com/documentation/signinwithapple/verifying-a-user).
   Allow the server to fetch keys from `https://appleid.apple.com/auth/keys`.
4. Atomically claim `identity.nonce` in shared storage until `identity.expiresAt`. Reject duplicates even
   across server instances. Never log the token or nonce.
5. Look up the account by Apple provider and `identity.subject`. For a new user, create the account and
   provider association together. Keep the saved profile when a returning user omits name or email.
   Treat the supplied name as display text. Apple may supply a private relay address.
6. Return the same authenticated user and credential format as email sign-in. Rate-limit the Apple route,
   preserve `x-auth-error` and `x-allowed-sign-in-methods` in custom error renderers and close any provider fallback routes that bypass policy.

## 3. Configure the Hono router

Install matching versions of the Swift and npm packages. Add the Apple hook to your existing hooks and
extend the configuration passed to `createAuthModule`. Replace the example bundle ID with yours.

```ts
import { SignInMethod } from '@kamaalio/kamaal-auth-hono';

const config = {
  ...existingConfig,
  allowedSignInMethods: [SignInMethod.Email, SignInMethod.Apple],
  appleAudiences: ['com.example.app'],
};
```

Use both methods in staging first. In production, omit `allowedSignInMethods` to keep email as the default.
Enabling Apple requires both a nonempty audience list and an Apple hook.

## 4. Connect the Swift app

Regenerate your OpenAPI client with the new routes, then implement the following in `AuthRequestHooks`.
All paths are relative to the auth base path.

| Hook                  | Request                                                                      | Result                                                       |
| --------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `signInMethods()`     | Public `GET /sign-in-methods`                                                | Decode `allowed_sign_in_methods` as `[SignInMethod]`.        |
| `signInWithApple(_:)` | `POST /sign-in/apple` with `identity_token`, raw `nonce` and optional `name` | Parse the same credential headers as email sign-in.          |
| `session()`           | Authenticated `GET /session`                                                 | Pass `session.sign_in_method` to `AuthSession.signInMethod`. |

Use `AuthErrorBody.failure(status:body:)` or forward the code and `context.allowed_sign_in_methods` in
`AuthRequestFailure`. Share one `AuthTokenProvider` between the client and `AuthorizationMiddleware`.
Protected requests read the comma-separated `x-allowed-sign-in-methods` header without consuming the body.
The sign-in screen checks the server once after launch or explicit sign-out. Cached methods are an offline fallback. A rejection that supplies methods skips discovery.
Switching forms or returning to the foreground does not trigger discovery. Custom sign-in screens can call `await auth.loadSignInMethodsIfNeeded()`
and display a sign-in prompt when `auth.requiresSignInAgain` is true.

## 5. Verify the rollout

1. Request `GET /sign-in-methods` without credentials. With both methods enabled, expect
   `{"allowed_sign_in_methods":["email","apple"]}` and both controls on the sign-in screen.
2. On each signed build, cancel Apple authorization and confirm you stay signed out. Then sign in, sign out
   and return with the same Apple account. Confirm the same user ID survives token refresh and relaunch.
3. Before enforcing Apple, give existing users a verified linking flow. Require proof of the existing account
   and Apple identity, including when emails match. Test Hide My Email and confirm existing data remains accessible.
4. Release the compatible client. Once linking is available, set `allowedSignInMethods: [SignInMethod.Apple]`
   and redeploy the server. No further client release is needed for this change.
5. With an existing email session, send a protected request. Verify the server returns HTTP 401 with
   `x-auth-error: SIGN_IN_METHOD_NOT_ALLOWED` and `x-allowed-sign-in-methods: apple`. The app clears the session
   and prompts for Apple sign-in without a discovery request. Verify Apple sessions survive. Older email-only builds must upgrade.

A legacy server without discovery defaults to email. Network failures preserve the last policy for the
app’s storage namespace. A disconnected device learns about policy changes on its next authenticated request.
Gate separately accessible offline data in the app. To reopen email sign-in, redeploy with both methods enabled.
