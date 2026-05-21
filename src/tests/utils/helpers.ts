import type { Context } from "elysia";
import { serialize as serializeCookie } from "cookie";
import { HEADER_KEY } from "./constants";

const SECRET_1 = "secrets must be unique and must not";
const SECRET_2 = "be used elsewhere, nor be sentences";

const MULTIPLE_SECRETS_1 = ["secret1", "secret2"];
const MULTIPLE_SECRETS_2 = ["secret3", "secret4"];

// We do this to create a closure where we can externally switch the boolean value
export const { getSingleSecret, getMultipleSecrets, switchSecret } = (() => {
  let secretSwitcher = false;

  return {
    getSingleSecret: () => (secretSwitcher ? SECRET_1 : SECRET_2),
    getMultipleSecrets: () => (secretSwitcher ? MULTIPLE_SECRETS_1 : MULTIPLE_SECRETS_2),
    switchSecret: () => {
      secretSwitcher = !secretSwitcher;
      return secretSwitcher;
    },
  };
})();

/**
 * Parses the mock Elysia cookie.
 * @param c The mock Context
 * @param cookieName The name of the cookie
 * @returns The set-cookie header string and the cookie value
 */
export const getCookieValueFromResponse = (c: any, cookieName: string) => {
  const cookieObj = c.cookie[cookieName];
  const setCookieString = serializeCookie(cookieName, cookieObj.value || "", cookieObj.options || {});
  const cookieValue = setCookieString.substring(setCookieString.indexOf("=") + 1, setCookieString.indexOf(";"));

  return {
    setCookie: setCookieString,
    cookieValue,
  };
};

// Returns the cookie value from the request/context
export const getCookieFromRequest = (cookieName: string, c: any) => c.cookie[cookieName]?.value ?? "";

// Returns the cookie value
export const getCookieFromResponse = (c: any, cookieName: string) => {
  const { cookieValue } = getCookieValueFromResponse(c, cookieName);
  return cookieValue;
};

/**
 * Given a context object, it will attach the CSRF header and cookie values.
 * @param c The Context object
 * @param bodyResponseToken The CSRF token from the response body
 * @param cookieName The name of the CSRF cookie
 * @param headerKey The name of the CSRF header
 */
export const attachResponseValuesToRequest = ({
  requestContext,
  bodyResponseToken,
  cookieName = "__Host-psifi.x-csrf-token",
  headerKey = HEADER_KEY,
}: {
  requestContext: any;
  bodyResponseToken: string;
  cookieName?: string;
  headerKey?: string;
}) => {
  requestContext.headers[headerKey] = bodyResponseToken;
  requestContext.request.headers.set(headerKey, bodyResponseToken);
};
