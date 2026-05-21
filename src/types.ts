import { Elysia } from "elysia";
import type { Context } from "elysia";

export type SameSiteType = boolean | "lax" | "strict" | "none";
export type TokenRetriever = (c: Context) => string | null | undefined;

export type CsrfTokenCookieOptions = {
  domain?: string;
  expires?: Date;
  httpOnly?: boolean;
  maxAge?: number;
  path?: string;
  priority?: "low" | "medium" | "high";
  partitioned?: boolean;
  sameSite?: true | false | "lax" | "strict" | "none";
  secure?: boolean;
};

export type CsrfSecretRetriever = (c: Context) => string | Array<string>;

export type DoubleCsrfConfigOptions = Partial<DoubleCsrfConfig> & {
  getSecret: CsrfSecretRetriever;
  getSessionIdentifier: (c: Context) => string;
};

export type DoubleCsrfProtection = Elysia<any, any, any, any, any, any, any>;
export type CsrfRequestMethod = "GET" | "HEAD" | "PATCH" | "PUT" | "POST" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE";
export type CsrfIgnoredRequestMethods = Array<CsrfRequestMethod>;
export type CsrfRequestValidator = (c: Context) => boolean;
export type CsrfTokenValidator = (c: Context, possibleSecrets: Array<string>) => boolean;
export type CsrfTokenGenerator = (c: Context, options?: GenerateCsrfTokenOptions) => string;

export type CsrfErrorConfig = {
  statusCode: number;
  message: string;
  code: string | undefined;
};
export type CsrfErrorConfigOptions = Partial<CsrfErrorConfig>;

export type GenerateCsrfTokenConfig = {
  overwrite: boolean;
  /**
   * @deprecated leave this as the default value, to be removed in the future
   */
  validateOnReuse: boolean;
  cookieOptions: CsrfTokenCookieOptions;
};
export type GenerateCsrfTokenOptions = Partial<GenerateCsrfTokenConfig>;

export interface DoubleCsrfConfig {
  /**
   * A function that returns a secret or an array of secrets.
   * The first secret should be the newest/preferred secret.
   * You do not need to use the Elysia context, but it is available if you need it.
   * @param c The Elysia Context object (optional)
   * @returns A secret or an array of secrets
   */
  getSecret: CsrfSecretRetriever;

  /**
   * A function which takes in the Elysia Context and returns the unique session identifier for that request.
   * The session identifier will be used when generating a token, this means a CSRF token can only
   * be used by the session for which it was generated.
   * Should return the JWT or session ID if you're using that as your session identifier.
   *
   * @param c The Elysia Context object
   * @returns The unique session identifier for the incoming request
   */
  getSessionIdentifier: (c: Context) => string;

  /**
   * The name of the cookie to contain the CSRF token.
   * You should always use the __Host- or __Secure- prefix in production.
   * @default "__Host-psifi.x-csrf-token"
   */
  cookieName: string;

  /**
   * The options for the HTTPOnly cookie that will be set on the response.
   * @default { sameSite: "strict", path: "/", secure: true, httpOnly: true }
   */
  cookieOptions: CsrfTokenCookieOptions;

  /**
   * Used to separate the contents of the message used for hmac generation.
   * The messageDelimiter is used to join an array of:
   * [uniqueIdentifier.length, uniqueIdentifier, randomValue.length, randomValue]
   * This should be different to the csrfTokenDelimiter.
   * @default "!"
   */
  messageDelimiter: string;

  /**
   * Used to separate the hmac and the randomValue to construct the csrfToken.
   * The csrfToken will be in the format:
   *     ${hmac}${csrfTokenDelimiter}${randomValue}
   * This should be different to the messageDelimiter.
   * @default "."
   */
  csrfTokenDelimiter: string;

  /**
   * The size in bytes of the random value used as part of the message
   * to generate the hmac.
   * @default 32
   */
  size: number;

  /**
   * The hmac algorithm to use when calling createHmac.
   * @default "sha256"
   */
  hmacAlgorithm: string;

  /**
   * The methods that will be ignored by the middleware.
   * @default ["GET", "HEAD", "OPTIONS"]
   */
  ignoredMethods: CsrfIgnoredRequestMethods;

  /**
   * A function that should retrieve the csrf token from the request.
   * Common ways to retrieve the token are from the request body or request headers.
   * @param c The Elysia Context object
   * @returns The CSRF token sent by the client on the incoming request
   * @default (c) => c.headers["x-csrf-token"]
   */
  getCsrfTokenFromRequest: TokenRetriever;

  /**
   * Configuration for the error that is thrown any time CSRF token validation fails.
   * @default { statusCode: 403, message: "invalid csrf token", code: "EBADCSRFTOKEN" }
   */
  errorConfig: CsrfErrorConfigOptions;

  /**
   * A function that returns true or false to determine whether the request requires CSRF
   * protection. Use this with extreme caution, for example, use it to avoid CSRF protection
   * for a native app but still have it for the web app. It's crucial you know when skipping CSRF
   * protection is safe for your use case.
   * @param c The Elysia Context object
   * @returns true if the request does not need csrf protection, false if it does
   * @default undefined
   */
  skipCsrfProtection: (c: Context) => boolean;
}

export interface DoubleCsrfUtilities {
  /**
   * The error that will be thrown if a request is invalid.
   */
  invalidCsrfTokenError: Error & { statusCode?: number; code?: string };

  /**
   * Generates a token, sets a cookie with the token in the response cookies, and returns the token.
   * The cookie will use the cookieOptions passed in to this function to override the ones originally configured.
   * @param c The Elysia Context object
   * @param options Options for token generation
   * @returns The CSRF token generated for the request
   */
  generateCsrfToken: CsrfTokenGenerator;

  /**
   * Validates the request, assuring that the csrf token and hash pair are valid.
   * @param c The Elysia Context object
   * @returns true if the request is valid, false otherwise
   */
  validateRequest: CsrfRequestValidator;

  /**
   * Elysia plugin that provides CSRF protection.
   * This should typically be registered as a global plugin.
   */
  doubleCsrfProtection: DoubleCsrfProtection;
}
