import { serialize as serializeCookie } from "cookie";
import { describe, expect, it } from "vitest";
import { doubleCsrf } from "../index.js";
import type { GenerateCsrfTokenOptions, DoubleCsrfConfigOptions } from "../types";
import { HEADER_KEY, TEST_TOKEN } from "./utils/constants.js";
import {
  getCookieFromRequest,
  getCookieFromResponse,
  getCookieValueFromResponse,
  switchSecret,
} from "./utils/helpers.js";
import { generateMocks, generateMocksWithToken, setCsrfCookieOnRequest } from "./utils/mock.js";

type CreateTestsuite = (
  name: string,
  doubleCsrfOptions: DoubleCsrfConfigOptions,
) => void;

export const createTestSuite: CreateTestsuite = (name, doubleCsrfOptions) => {
  describe(name, () => {
    const { invalidCsrfTokenError, generateCsrfToken, validateRequest, doubleCsrfProtection } =
      doubleCsrf(doubleCsrfOptions);

    const {
      cookieName = "__Host-psifi.x-csrf-token",
      csrfTokenDelimiter = ".",
      cookieOptions: { path = "/", secure = true, sameSite = "strict", httpOnly = true, maxAge } = {},
      errorConfig = {
        statusCode: 403,
        message: "invalid csrf token",
        code: "EBADCSRFTOKEN",
      },
      ignoredMethods = ["GET", "HEAD", "OPTIONS"],
      skipCsrfProtection,
    } = doubleCsrfOptions;

    const ignoredMethodsSet = new Set(ignoredMethods);

    const requiresCsrfProtection = (c: any) => {
      const shouldSkip = typeof skipCsrfProtection === "function" && skipCsrfProtection(c);
      return !(ignoredMethodsSet.has(c.request.method) || (typeof shouldSkip === "boolean" && shouldSkip));
    };

    const generateMocksWithTokenInternal = () =>
      generateMocksWithToken({
        cookieName,
        generateCsrfToken,
        validateRequest,
      });

    it("should initialize error via config options", () => {
      expect(errorConfig.message).toBe(invalidCsrfTokenError.message);
      expect(errorConfig.statusCode).toBe(invalidCsrfTokenError.statusCode);
      expect(errorConfig.code).toBe(invalidCsrfTokenError.code);
    });

    describe("generateCsrfToken", () => {
      it("should attach the csrf token to the response and return a token with random value", () => {
        const { csrfToken, decodedCookieValue, setCookie } = generateMocksWithTokenInternal();

        const expectedSetCookieValue = serializeCookie(cookieName, decodedCookieValue, {
          path,
          httpOnly,
          secure,
          sameSite,
        });

        expect(setCookie).toBe(expectedSetCookieValue);
        const [hmacFromCsrfToken, randomValueFromCsrfToken] = csrfToken.split(csrfTokenDelimiter);
        const [hmacFromCookieValue, randomValueFromCookieValue] = decodedCookieValue.split(csrfTokenDelimiter);
        expect(hmacFromCsrfToken).toBeTypeOf("string");
        expect(randomValueFromCsrfToken).toBeTypeOf("string");
        expect(hmacFromCsrfToken).not.toBe("");
        expect(randomValueFromCsrfToken).not.toBe("");
        expect(hmacFromCsrfToken).toBe(hmacFromCookieValue);
        expect(randomValueFromCsrfToken).toBe(randomValueFromCookieValue);
      });

      it("should reuse a csrf token if a csrf cookie is already present, and overwrite is set to false", () => {
        const { mockContext, csrfToken, cookieValue: oldCookieValue } = generateMocksWithTokenInternal();

        // reset mock cookie value options to simulate a fresh context with the same cookie
        mockContext.cookie[cookieName].options = {};

        // overwrite is false by default
        const generatedToken = generateCsrfToken(mockContext);
        const newCookieValue = getCookieFromResponse(mockContext, cookieName);

        expect(generatedToken).toBe(csrfToken);
        expect(newCookieValue).toBe(oldCookieValue);
      });

      it("should generate a new token even if a csrf cookie is already present, if overwrite is set to true", () => {
        const { mockContext, csrfToken, cookieValue: oldCookieValue } = generateMocksWithTokenInternal();

        const generatedToken = generateCsrfToken(mockContext, {
          overwrite: true,
        });
        const newCookieValue = getCookieFromResponse(mockContext, cookieName);
        expect(oldCookieValue).toBeTypeOf("string");
        expect(newCookieValue).toBeTypeOf("string");
        expect(oldCookieValue).not.toBe("");
        expect(newCookieValue).not.toBe("");
        expect(newCookieValue).not.toBe(oldCookieValue);
        expect(generatedToken).not.toBe(csrfToken);
      });

      it("should throw if csrf cookie is present and invalid, overwrite is false, and validateOnReuse is enabled", () => {
        const { mockContext, decodedCookieValue } = generateMocksWithTokenInternal();
        // modify the cookie to make the csrf token invalid
        mockContext.cookie[cookieName].value = `${decodedCookieValue.split("|")[0]}|invalid-hash`;

        expect(() =>
          generateCsrfToken(mockContext, {
            overwrite: false,
            validateOnReuse: true,
          }),
        ).toThrow(invalidCsrfTokenError.message);

        // just an invalid value in the cookie
        mockContext.cookie[cookieName].value = "invalid-value";

        expect(() =>
          generateCsrfToken(mockContext, {
            overwrite: false,
            validateOnReuse: true,
          }),
        ).toThrow(invalidCsrfTokenError.message);
      });

      it("should not throw if csrf cookie is present and invalid when overwrite is false, and validateOnReuse is disabled", () => {
        const {
          mockContext,
          decodedCookieValue,
          cookieValue: oldCookieValue,
          csrfToken,
        } = generateMocksWithTokenInternal();

        let generatedToken = "";
        let newCookieValue = "";

        // modify the cookie to make the token invalid
        mockContext.cookie[cookieName].value = `${decodedCookieValue.split(csrfTokenDelimiter)[0]}|invalid-token`;
        expect(() => {
          generatedToken = generateCsrfToken(mockContext, {
            overwrite: false,
            validateOnReuse: false,
          });
        }).not.toThrow();
        newCookieValue = getCookieFromResponse(mockContext, cookieName);
        expect(newCookieValue).not.toBe(oldCookieValue);
        expect(generatedToken).not.toBe(csrfToken);

        // just an invalid value in the cookie
        mockContext.cookie[cookieName].value = "invalid-value";

        expect(() => {
          generatedToken = generateCsrfToken(mockContext, {
            overwrite: false,
            validateOnReuse: false,
          });
        }).not.toThrow();

        newCookieValue = getCookieFromResponse(mockContext, cookieName);
        expect(newCookieValue).not.toBe(oldCookieValue);
        expect(generatedToken).not.toBe(csrfToken);
      });

      it("should return existing CSRF token for a GET request that does not send the CSRF token", () => {
        const { mockContext, csrfToken } = generateMocksWithTokenInternal();
        mockContext.request = new Request("https://example.com/test", { method: "GET" });
        mockContext.headers[HEADER_KEY] = undefined;
        mockContext.request.headers.delete(HEADER_KEY);
        const reusedToken = generateCsrfToken(mockContext);

        expect(reusedToken).toBe(csrfToken);
      });

      it("should return a new and valid CSRF token for a GET request that does not send the CSRF token or have the CSRF cookie", () => {
        const { mockContext, csrfToken } = generateMocksWithTokenInternal();
        mockContext.request = new Request("https://example.com/test", { method: "GET" });
        mockContext.headers[HEADER_KEY] = undefined;
        mockContext.request.headers.delete(HEADER_KEY);
        mockContext.cookie[cookieName].remove();

        const newToken = generateCsrfToken(mockContext);
        setCsrfCookieOnRequest(mockContext, cookieName);
        expect(newToken).not.toBe(csrfToken);
        expect(validateRequest(mockContext)).toBe(false);
        mockContext.headers[HEADER_KEY] = newToken;
        mockContext.request.headers.set(HEADER_KEY, newToken);
        expect(validateRequest(mockContext)).toBe(true);
      });
    });

    describe("validateRequest", () => {
      it("should return false when no token has been generated", () => {
        const { mockContext } = generateMocks();
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should return false when a token is generated but not received in request", () => {
        const { mockContext, decodedCookieValue } = generateMocksWithTokenInternal();
        expect(getCookieFromRequest(cookieName, mockContext)).toBe(decodedCookieValue);

        // Wipe token
        mockContext.headers = {};
        mockContext.request.headers.delete(HEADER_KEY);
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should return false when token does not match", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        mockContext.headers[HEADER_KEY] = TEST_TOKEN;
        mockContext.request.headers.set(HEADER_KEY, TEST_TOKEN);
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should return false when cookie is not present", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        // Wipe csrf cookie
        mockContext.cookie[cookieName].remove();
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should return false when the tokens match and the hmac is empty", () => {
        const { mockContext, decodedCookieValue } = generateMocksWithTokenInternal();
        const [_, randomValue] = decodedCookieValue.split(csrfTokenDelimiter);
        const invalidToken = `${csrfTokenDelimiter}${randomValue}`;
        mockContext.cookie[cookieName].value = invalidToken;
        mockContext.headers["x-csrf-token"] = invalidToken;
        mockContext.request.headers.set("x-csrf-token", invalidToken);
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should return false when the tokens match and the randomValue is empty", () => {
        const { mockContext, decodedCookieValue } = generateMocksWithTokenInternal();
        const [hmac] = decodedCookieValue.split(csrfTokenDelimiter);
        const invalidToken = `${hmac}${csrfTokenDelimiter}`;
        mockContext.cookie[cookieName].value = invalidToken;
        mockContext.headers["x-csrf-token"] = invalidToken;
        mockContext.request.headers.set("x-csrf-token", invalidToken);
        expect(validateRequest(mockContext)).toBe(false);
      });

      it("should override originally configured cookie options", () => {
        const { mockContext, cookieValue } = generateMocksWithTokenInternal();
        const { setCookie } = getCookieValueFromResponse(mockContext, cookieName);
        const setCookiePrefix = `${cookieName}=${cookieValue};`;

        expect(setCookie).toBeTypeOf("string");
        expect(setCookie.startsWith(setCookiePrefix)).toBe(true);
        expect(setCookie.includes("HttpOnly")).toBe(httpOnly);
        expect(setCookie.includes("Secure")).toBe(secure);
        expect(setCookie).toContain(`Path=${path}`);

        mockContext.request = new Request("https://example.com/test", { method: "GET" });
        mockContext.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(mockContext, options);
        if (requiresCsrfProtection(mockContext)) {
          if (!validateRequest(mockContext)) {
            throw invalidCsrfTokenError;
          }
        }

        const overridePath = "/override";
        const overrideSecure = !secure;
        const overrideHttpOnly = !httpOnly;
        const maxAgeOverride = 24 * 60 * 60; // in seconds

        mockContext.csrfToken({
          cookieOptions: {
            path: overridePath,
            secure: overrideSecure,
            httpOnly: overrideHttpOnly,
            maxAge: maxAgeOverride,
          },
        });

        const { setCookie: setCookieOverride } = getCookieValueFromResponse(mockContext, cookieName);
        expect(setCookieOverride.startsWith(setCookiePrefix)).toBe(true);
        expect(setCookieOverride).not.toBe(setCookie);
        expect(setCookieOverride.includes("HttpOnly")).toBe(overrideHttpOnly);
        expect(setCookieOverride.includes("Secure")).toBe(overrideSecure);
        expect(setCookieOverride).toContain(`Path=${overridePath}`);
        expect(setCookieOverride).toContain(`Max-Age=${maxAgeOverride}`);
      });
    });

    describe("doubleCsrfProtection", () => {
      const assertProtectionToThrow = (c: any) => {
        expect(() => {
          c.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(c, options);
          if (requiresCsrfProtection(c)) {
            if (!validateRequest(c)) {
              throw invalidCsrfTokenError;
            }
          }
        }).to.throw(invalidCsrfTokenError.message);
      };

      const assertProtectionToNotThrow = (c: any) => {
        expect(() => {
          c.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(c, options);
          if (requiresCsrfProtection(c)) {
            if (!validateRequest(c)) {
              throw invalidCsrfTokenError;
            }
          }
        }).to.not.throw();
      };

      it("should allow requests with an ignored method", () => {
        const { mockContext } = generateMocks();
        mockContext.request = new Request("https://example.com/test", { method: "GET" });
        expect(() => {
          mockContext.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(mockContext, options);
          if (requiresCsrfProtection(mockContext)) {
            if (!validateRequest(mockContext)) {
              throw invalidCsrfTokenError;
            }
          }
        }).to.not.throw();

        // Show an invalid case
        const { mockContext: mockContextWithToken } = generateMocksWithToken({
          cookieName,
          generateCsrfToken,
          validateRequest,
        });
        mockContextWithToken.request = new Request("https://example.com/test", { method: "POST" });
        assertProtectionToThrow(mockContextWithToken);

        // Works as get
        mockContextWithToken.request = new Request("https://example.com/test", { method: "GET" });
        assertProtectionToNotThrow(mockContextWithToken);
      });

      it("should allow a valid request", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        assertProtectionToNotThrow(mockContext);
      });

      it("should not allow request after secret rotation", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        assertProtectionToNotThrow(mockContext);
        switchSecret();
        assertProtectionToThrow(mockContext);
      });

      it("should not allow a protected request with no cookie", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        mockContext.cookie[cookieName].remove();
        assertProtectionToThrow(mockContext);
      });

      it("should not allow a protected request with no token", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        mockContext.headers[HEADER_KEY] = undefined;
        mockContext.request.headers.delete(HEADER_KEY);
        assertProtectionToThrow(mockContext);
      });

      it("should not allow a protected request with a mismatching token and cookie", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        assertProtectionToNotThrow(mockContext);
        mockContext.headers[HEADER_KEY] = TEST_TOKEN;
        mockContext.request.headers.set(HEADER_KEY, TEST_TOKEN);
        assertProtectionToThrow(mockContext);
      });

      it("should attach generateCsrfToken to request via csrfToken", () => {
        const { mockContext } = generateMocksWithTokenInternal();
        mockContext.request = new Request("https://example.com/test", { method: "GET" });

        expect(mockContext.csrfToken).toBeUndefined();
        assertProtectionToNotThrow(mockContext);
        expect(mockContext.csrfToken).toBeTypeOf("function");
      });
    });
  });
};
