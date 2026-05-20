import { describe, expect, it } from "vitest";
import { doubleCsrf } from "../index.js";
import type { DoubleCsrfConfigOptions } from "../types";
import { createTestSuite } from "./testsuite.js";
import { HEADER_KEY } from "./utils/constants.js";
import { attachResponseValuesToRequest, getMultipleSecrets, getSingleSecret } from "./utils/helpers.js";
import { generateMocks, generateMocksWithToken } from "./utils/mock.js";

createTestSuite("csrf-csrf default configuration with single secret", {
  getSecret: getSingleSecret,
  getSessionIdentifier: (c) => c.session?.id ?? "",
  skipCsrfProtection: () => false,
});

createTestSuite("csrf-csrf default configuration with multiple secrets", {
  getSecret: getMultipleSecrets,
  getSessionIdentifier: (c) => c.session?.id ?? "",
  cookieOptions: {
    sameSite: "lax",
  },
});

createTestSuite("csrf-csrf with custom options, multiple secrets", {
  getSecret: getMultipleSecrets,
  getSessionIdentifier: (c) => c.session?.id ?? "",
  cookieOptions: { sameSite: "strict" },
  messageDelimiter: "~",
  csrfTokenDelimiter: "|",
  size: 64,
  cookieName: "__Host.test-the-thing.token",
  errorConfig: {
    statusCode: 401,
    message: "GO AWAY",
    code: "FAKE",
  },
});

describe("csrf-csrf token-rotation", () => {
  const doubleCsrfOptions: Omit<DoubleCsrfConfigOptions, "getSecret" | "getSessionIdentifier"> = {};

  const { cookieName = "__Host-psifi.x-csrf-token" } = doubleCsrfOptions;

  const SECRET1 = "secret1";
  const SECRET2 = "secret2";

  const generateMocksWithMultipleSecrets = (secrets: string[] | string) => {
    const { generateCsrfToken, validateRequest } = doubleCsrf({
      ...doubleCsrfOptions,
      getSecret: () => secrets,
      getSessionIdentifier: (c) => c.session?.id ?? "",
    });

    return {
      ...generateMocksWithToken({
        cookieName,
        generateCsrfToken,
        validateRequest,
      }),
      validateRequest,
      generateCsrfToken,
    };
  };

  describe("validating requests with combination of different secret/s", () => {
    // Generate request --> CSRF token with secret1
    // We will then match a request with token and secret1 with other combinations of secrets
    const { mockContext, validateRequest } = generateMocksWithMultipleSecrets(SECRET1);
    expect(validateRequest(mockContext)).toBe(true);

    it("should be valid with 1 matching secret", () => {
      expect(generateMocksWithMultipleSecrets(SECRET1).validateRequest(mockContext)).toBe(true);
    });

    it("should be valid with 1/1 matching secret in array", () => {
      expect(generateMocksWithMultipleSecrets([SECRET1]).validateRequest(mockContext)).toBe(true);
    });

    it("should be valid with 1/2 matching secrets in array, first secret matches", () => {
      expect(generateMocksWithMultipleSecrets([SECRET1, SECRET2]).validateRequest(mockContext)).toBe(true);
    });

    it("should be valid with 1/2 matching secrets in array, second secret matches", () => {
      expect(generateMocksWithMultipleSecrets([SECRET2, SECRET1]).validateRequest(mockContext)).toBe(true);
    });

    it("should be invalid with 0/1 matching secret in array", () => {
      expect(generateMocksWithMultipleSecrets([SECRET2]).validateRequest(mockContext)).toBe(false);
    });

    it("should be invalid with 0/2 matching secrets in array", () => {
      expect(generateMocksWithMultipleSecrets(SECRET2).validateRequest(mockContext)).toBe(false);
    });

    it("should be invalid with 0/3 matching secrets in array", () => {
      expect(generateMocksWithMultipleSecrets(["invalid0", "invalid1", "invalid2"]).validateRequest(mockContext)).toBe(
        false,
      );
    });
  });

  describe("should generate tokens correctly, simulating token rotations", () => {
    const getEmptyContext = () => {
      const { mockContext } = generateMocks();
      return mockContext;
    };

    const { validateRequest: validateRequestWithSecret1 } = generateMocksWithMultipleSecrets(SECRET1);

    const { validateRequest: validateRequestWithSecret2 } = generateMocksWithMultipleSecrets(SECRET2);

    const { generateCsrfToken: generateTokenWithSecret1And2 } = generateMocksWithMultipleSecrets([SECRET1, SECRET2]);

    const { generateCsrfToken: generateTokenWithSecret2And1 } = generateMocksWithMultipleSecrets([SECRET2, SECRET1]);

    it("should reuse existing token on request with SECRET1, while current is [SECRET1, SECRET2]", () => {
      const { mockContext } = generateMocksWithMultipleSecrets(SECRET1);
      const newContext = getEmptyContext();

      newContext.cookie[cookieName].value = mockContext.cookie[cookieName].value;

      const token = generateTokenWithSecret1And2(newContext);
      attachResponseValuesToRequest({
        requestContext: newContext,
        headerKey: HEADER_KEY,
        cookieName,
        bodyResponseToken: token,
      });

      expect(validateRequestWithSecret1(newContext)).toBe(true);
      expect(validateRequestWithSecret2(newContext)).toBe(false);
    });

    it("should reuse existing token on request with SECRET1, while current is [SECRET2, SECRET1]", () => {
      const { mockContext } = generateMocksWithMultipleSecrets(SECRET1);
      const newContext = getEmptyContext();

      newContext.cookie[cookieName].value = mockContext.cookie[cookieName].value;

      const token = generateTokenWithSecret2And1(newContext);
      attachResponseValuesToRequest({
        requestContext: newContext,
        headerKey: HEADER_KEY,
        cookieName,
        bodyResponseToken: token,
      });

      expect(validateRequestWithSecret1(newContext)).toBe(true);
      expect(validateRequestWithSecret2(newContext)).toBe(false);
    });

    it("should generate new token (with secret 1) on request with SECRET2, while current is [SECRET1, SECRET2], if overwrite is true", () => {
      const { mockContext } = generateMocksWithMultipleSecrets(SECRET2);
      const newContext = getEmptyContext();

      newContext.cookie[cookieName].value = mockContext.cookie[cookieName].value;

      const token = generateTokenWithSecret1And2(newContext, {
        overwrite: true,
      });

      attachResponseValuesToRequest({
        requestContext: newContext,
        headerKey: HEADER_KEY,
        cookieName,
        bodyResponseToken: token,
      });

      expect(validateRequestWithSecret2(newContext)).toBe(false);
      expect(validateRequestWithSecret1(newContext)).toBe(true);
    });

    it("should generate new token (with secret 2) on request with SECRET2, while current is [SECRET2, SECRET1], if overwrite is true", () => {
      const { mockContext } = generateMocksWithMultipleSecrets(SECRET2);
      const newContext = getEmptyContext();

      newContext.cookie[cookieName].value = mockContext.cookie[cookieName].value;

      const token = generateTokenWithSecret2And1(newContext, {
        overwrite: true,
      });

      attachResponseValuesToRequest({
        requestContext: newContext,
        headerKey: HEADER_KEY,
        cookieName,
        bodyResponseToken: token,
      });

      expect(validateRequestWithSecret2(newContext)).toBe(true);
      expect(validateRequestWithSecret1(newContext)).toBe(false);
    });
  });
});
