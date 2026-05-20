import { createHmac, randomBytes } from "node:crypto";
import { Elysia } from "elysia";
import type { Context } from "elysia";

import type {
  CsrfRequestMethod,
  CsrfRequestValidator,
  CsrfTokenGenerator,
  CsrfTokenValidator,
  DoubleCsrfConfigOptions,
  DoubleCsrfProtection,
  DoubleCsrfUtilities,
  GenerateCsrfTokenConfig,
  GenerateCsrfTokenOptions,
} from "./types";

export * from "./types";

export class CsrfError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, message: string, code: string) {
    super(message);
    this.name = "CsrfError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function doubleCsrf({
  getSecret,
  getSessionIdentifier,
  cookieName = "__Host-psifi.x-csrf-token",
  cookieOptions: { sameSite = "strict", path = "/", secure = true, httpOnly = true, ...remainingCookieOptions } = {},
  messageDelimiter = "!",
  csrfTokenDelimiter = ".",
  size = 32,
  hmacAlgorithm = "sha256",
  ignoredMethods = ["GET", "HEAD", "OPTIONS"],
  getCsrfTokenFromRequest = (c) => c.headers["x-csrf-token"] || c.request.headers.get("x-csrf-token"),
  errorConfig: { statusCode = 403, message = "invalid csrf token", code = "EBADCSRFTOKEN" } = {},
  skipCsrfProtection,
}: DoubleCsrfConfigOptions): DoubleCsrfUtilities {
  const ignoredMethodsSet = new Set(ignoredMethods);
  const defaultCookieOptions = {
    sameSite,
    path,
    secure,
    httpOnly,
    ...remainingCookieOptions,
  };

  const requiresCsrfProtection = (c: Context) => {
    const shouldSkip = typeof skipCsrfProtection === "function" && skipCsrfProtection(c);
    // Explicitly check the return type is boolean so we don't accidentally skip protection for other truthy values
    return !(ignoredMethodsSet.has(c.request.method as CsrfRequestMethod) || (typeof shouldSkip === "boolean" && shouldSkip));
  };

  const invalidCsrfTokenError = new CsrfError(statusCode, message, code);

  const constructMessage = (c: Context, randomValue: string) => {
    const uniqueIdentifier = getSessionIdentifier(c);
    const messageValues = [uniqueIdentifier.length, uniqueIdentifier, randomValue.length, randomValue];
    return messageValues.join(messageDelimiter);
  };

  const getPossibleSecrets = (c: Context) => {
    const getSecretResult = getSecret(c);
    return Array.isArray(getSecretResult) ? getSecretResult : [getSecretResult];
  };

  const generateHmac = (secret: string, message: string) => {
    return createHmac(hmacAlgorithm, secret).update(message).digest("hex");
  };

  const generateCsrfTokenInternal = (
    c: Context,
    { overwrite, validateOnReuse }: Omit<GenerateCsrfTokenConfig, "cookieOptions">,
  ) => {
    const possibleSecrets = getPossibleSecrets(c);
    const cookieObj = c.cookie[cookieName];

    // If cookie is not present, this is a new user (no existing csrfToken)
    // If overwrite is true, always generate a new token.
    // If the existing token is valid, return it
    // If the existing token is not valid and validateOnReuse is true, throw an error
    // If the existing token is not valid and validateOnReuse is false, silently ignore, return new valid token
    if (cookieObj && cookieObj.value !== undefined && !overwrite) {
      // If the current token is valid, reuse it
      if (validateCsrfTokenCookie(c, possibleSecrets)) {
        return getCsrfTokenFromCookie(c);
      }

      // If the current token is invalid and validateOnReuse is true, throw here
      if (validateOnReuse) {
        throw invalidCsrfTokenError;
      }
    }
    // otherwise, generate a completely new token
    // the 'newest' or preferred secret is the first one in the array
    const secret = possibleSecrets[0];
    const randomValue = randomBytes(size).toString("hex");
    const message = constructMessage(c, randomValue);
    const hmac = generateHmac(secret, message);
    const csrfToken = `${hmac}${csrfTokenDelimiter}${randomValue}`;

    return csrfToken;
  };

  // Generates a token, sets the cookie on the response and returns the token.
  // This should be used in routes or middleware to provide users with a token.
  // The value returned from this should ONLY be sent to the client via a response payload.
  // Do NOT send the csrfToken as a cookie, embed it in your HTML response, or as JSON.
  const generateCsrfToken: CsrfTokenGenerator = (
    c: Context,
    { cookieOptions = defaultCookieOptions, overwrite = false, validateOnReuse = false } = {},
  ) => {
    const csrfToken = generateCsrfTokenInternal(c, {
      overwrite,
      validateOnReuse,
    });
    c.cookie[cookieName].set({
      value: csrfToken,
      ...defaultCookieOptions,
      ...cookieOptions,
    });
    return csrfToken;
  };

  const getCsrfTokenFromCookie = (c: Context) => {
    const cookieVal = c.cookie[cookieName]?.value;
    return typeof cookieVal === "string" ? cookieVal : "";
  };

  const validateHmac = ({
    expectedHmac,
    c,
    randomValue,
    possibleSecrets,
  }: { expectedHmac: string; possibleSecrets: Array<string>; randomValue: string; c: Context }) => {
    const message = constructMessage(c, randomValue);
    for (const secret of possibleSecrets) {
      const hmacForSecret = generateHmac(secret, message);
      if (expectedHmac === hmacForSecret) return true;
    }

    return false;
  };

  const validateCsrfTokenCookie = (c: Context, possibleSecrets: Array<string>) => {
    const csrfTokenFromCookie = getCsrfTokenFromCookie(c);
    const [expectedHmac, randomValue] = csrfTokenFromCookie.split(csrfTokenDelimiter);

    if (
      typeof expectedHmac !== "string" ||
      expectedHmac === "" ||
      typeof randomValue !== "string" ||
      randomValue === ""
    ) {
      return false;
    }

    return validateHmac({ expectedHmac, possibleSecrets, randomValue, c });
  };

  // given an array of secrets, checks whether at least one of the secrets constructs a matching hmac
  const validateCsrfToken: CsrfTokenValidator = (c, possibleSecrets) => {
    const csrfTokenFromCookie = getCsrfTokenFromCookie(c);
    const csrfTokenFromRequest = getCsrfTokenFromRequest(c);

    if (typeof csrfTokenFromCookie !== "string" || typeof csrfTokenFromRequest !== "string") return false;

    if (csrfTokenFromCookie === "" || csrfTokenFromRequest === "" || csrfTokenFromCookie !== csrfTokenFromRequest)
      return false;

    const [receivedHmac, randomValue] = csrfTokenFromCookie.split(csrfTokenDelimiter);

    if (typeof receivedHmac !== "string" || typeof randomValue !== "string" || randomValue === "") return false;

    // The reason it's safe for us to only validate the hmac and random value from the cookie here
    // is because we've already checked above whether the token in the cookie and the token provided
    // by the request are the same.
    return validateHmac({ expectedHmac: receivedHmac, c, possibleSecrets, randomValue });
  };

  const validateRequest: CsrfRequestValidator = (c) => {
    const possibleSecrets = getPossibleSecrets(c);
    return validateCsrfToken(c, possibleSecrets);
  };

  const doubleCsrfProtection: DoubleCsrfProtection = new Elysia({ name: "elysia-double-csrf" })
    .derive((c) => ({
      csrfToken: (options?: GenerateCsrfTokenOptions) => generateCsrfToken(c, options),
    }))
    .onBeforeHandle((c) => {
      if (requiresCsrfProtection(c)) {
        if (!validateRequest(c)) {
          throw invalidCsrfTokenError;
        }
      }
    });

  return {
    invalidCsrfTokenError,
    generateCsrfToken,
    validateRequest,
    doubleCsrfProtection,
  };
}
