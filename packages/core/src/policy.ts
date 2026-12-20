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
  function allowsSession(method?: SignInMethod, issued?: readonly SignInMethod[]): boolean {
    // Legacy credentials predate mixed policies. A missing method can only represent email.
    if (method == null) {
      return issued == null && methods.length === 1 && methods[0] === SignInMethod.Email;
    }

    if (!methods.includes(method)) {
      return false;
    }

    if (issued == null) {
      return methods.length === 1;
    }

    return methods.every(value => issued.includes(value)) && issued.every(value => methods.includes(value));
  }

  return { methods, allowsSession, allowsSignIn: (method: SignInMethod) => methods.includes(method) };
}
