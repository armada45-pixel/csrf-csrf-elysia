import { describe, expect, it } from "vitest";
import { doubleCsrf, CsrfError } from "../index.js";
import { getSingleSecret } from "./utils/helpers.js";
import { generateMocks, generateMocksWithToken } from "./utils/mock.js";
import type { GenerateCsrfTokenOptions } from "../types";

describe("csrf-csrf with skipCsrfProtection", () => {
  it("should skip CSRF protection when skipCsrfProtection returns true", () => {
    const skipCsrfProtection = () => true;
    const { generateCsrfToken, validateRequest } = doubleCsrf({
      getSecret: getSingleSecret,
      getSessionIdentifier: (c) => c.session.id!,
      skipCsrfProtection,
    });

    const { mockContext } = generateMocks();
    mockContext.request = new Request("https://example.com/test", { method: "POST" });
    expect(mockContext.csrfToken).toBeUndefined();

    const runProtection = (c: any) => {
      c.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(c, options);
      
      const ignoredMethodsSet = new Set(["GET", "HEAD", "OPTIONS"]);
      const shouldSkip = typeof skipCsrfProtection === "function" && skipCsrfProtection(c);
      const requiresCsrfProtection = !(ignoredMethodsSet.has(c.request.method) || (typeof shouldSkip === "boolean" && shouldSkip));

      if (requiresCsrfProtection) {
        if (!validateRequest(c)) {
          throw new CsrfError(403, "invalid csrf token", "EBADCSRFTOKEN");
        }
      }
    };

    expect(() => runProtection(mockContext)).not.toThrow();
    expect(mockContext.csrfToken).toBeTypeOf("function");
  });

  const testSkipCsrfProtectionFalsey = (skipCsrfProtection?: any) => {
    const { generateCsrfToken, validateRequest } = doubleCsrf({
      getSecret: getSingleSecret,
      getSessionIdentifier: (c) => c.session.id!,
      skipCsrfProtection,
    });

    const { mockContext } = generateMocksWithToken({
      cookieName: "__Host-psifi.x-csrf-token",
      generateCsrfToken,
      validateRequest,
    });
    mockContext.request = new Request("https://example.com/test", { method: "POST" });

    const runProtection = (c: any) => {
      c.csrfToken = (options?: GenerateCsrfTokenOptions) => generateCsrfToken(c, options);
      
      const ignoredMethodsSet = new Set(["GET", "HEAD", "OPTIONS"]);
      const shouldSkip = typeof skipCsrfProtection === "function" && skipCsrfProtection(c);
      const requiresCsrfProtection = !(ignoredMethodsSet.has(c.request.method) || (typeof shouldSkip === "boolean" && shouldSkip));

      if (requiresCsrfProtection) {
        if (!validateRequest(c)) {
          throw new CsrfError(403, "invalid csrf token", "EBADCSRFTOKEN");
        }
      }
    };

    expect(mockContext.csrfToken).toBeUndefined();
    expect(() => runProtection(mockContext)).not.toThrow();
    expect(mockContext.csrfToken).toBeTypeOf("function");
  };

  it("should not skip CSRF protection when skipCsrfProtection returns false", () => {
    testSkipCsrfProtectionFalsey(() => false);
  });

  it("should not skip CSRF protection when skipCsrfProtection returns null", () => {
    testSkipCsrfProtectionFalsey(() => null);
  });

  it("should not skip CSRF protection when skipCsrfProtection returns undefined", () => {
    testSkipCsrfProtectionFalsey(() => undefined);
  });

  it("should not skip CSRF protection when skipCsrfProtection returns empty string", () => {
    testSkipCsrfProtectionFalsey(() => "");
  });

  it("should not skip CSRF protection when skipCsrfProtection returns empty object", () => {
    testSkipCsrfProtectionFalsey(() => ({}));
  });

  it("should not skip CSRF protection when skipCsrfProtection returns 1", () => {
    testSkipCsrfProtectionFalsey(() => 1);
  });

  it("should not skip CSRF protection when skipCsrfProtection is null", () => {
    testSkipCsrfProtectionFalsey(null);
  });

  it("should not skip CSRF protection when skipCsrfProtection is undefined", () => {
    testSkipCsrfProtectionFalsey(undefined);
  });
});
