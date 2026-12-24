import { SignInMethod, MethodsSchema } from './methods.js';
import type { AuthConfig } from './config.js';
export function createAuthPolicy(config: Pick<AuthConfig, 'allowedSignInMethods'>) {
  const methods = [
    ...new Set(
      MethodsSchema.parse({
        allowed_sign_in_methods: config.allowedSignInMethods?.length
          ? config.allowedSignInMethods
          : [SignInMethod.Email],
      }).allowed_sign_in_methods,
    ),
  ];
  function allowsSession(method?: SignInMethod): boolean {
    // Only email-only deployments can accept credentials without a recorded method.
    return method == null ? methods.length === 1 && methods[0] === SignInMethod.Email : methods.includes(method);
  }

  return { methods, allowsSession, allowsSignIn: (method: SignInMethod) => methods.includes(method) };
}
