import { serialize as serializeCookie } from "cookie";
import { expect } from "vitest";
import type { CsrfRequestValidator, CsrfTokenGenerator } from "../../types.js";
import { COOKIE_SECRET, HEADER_KEY } from "./constants.js";
import { getCookieFromRequest, getCookieValueFromResponse } from "./helpers.js";

export class MockCookie {
  value: any;
  options: any = {};

  constructor(value?: any) {
    this.value = value;
  }

  set(config: any) {
    if (config && typeof config === "object") {
      const { value, ...options } = config;
      if (value !== undefined) {
        this.value = value;
      }
      this.options = { ...this.options, ...options };
    } else {
      this.value = config;
    }
    return this;
  }

  remove() {
    this.value = undefined;
    this.options = {};
    return this;
  }

  toString() {
    return this.value?.toString() ?? "";
  }
}

export const createMockCookieJar = (initialCookies: Record<string, any> = {}) => {
  const jar: Record<string, MockCookie> = {};
  for (const [key, val] of Object.entries(initialCookies)) {
    jar[key] = new MockCookie(val);
  }
  return new Proxy(jar, {
    get(target, prop: string) {
      if (typeof prop !== "string") return undefined;
      if (!(prop in target)) {
        target[prop] = new MockCookie();
      }
      return target[prop];
    },
    set(target, prop: string, value: any) {
      if (value instanceof MockCookie) {
        target[prop] = value;
      } else {
        if (!(prop in target)) {
          target[prop] = new MockCookie();
        }
        target[prop].set(value);
      }
      return true;
    }
  });
};

// Create some request context mocks
export const generateMocks = (sessionIdentifier?: string) => {
  const mockHeaders: Record<string, string | undefined> = {
    "x-csrf-token": "",
  };

  const webHeaders = new Headers();
  webHeaders.set("x-csrf-token", "");

  const mockRequest = new Request("https://example.com/test", {
    method: "POST",
    headers: webHeaders,
  });

  const mockContext = {
    request: mockRequest,
    headers: mockHeaders,
    cookie: createMockCookieJar(),
    session: {
      id: sessionIdentifier || "f5d7e7d1-a0dd-cf55-c0bb-5aa5aabe441f",
    },
  } as unknown as any;

  return {
    mockContext,
  };
};

export type GenerateMocksWithTokenOptions = {
  cookieName: string;
  generateCsrfToken: CsrfTokenGenerator;
  validateRequest: CsrfRequestValidator;
  sessionIdentifier?: string;
};

export const setCsrfCookieOnRequest = (c: any, cookieName: string) => {
  const { setCookie, cookieValue } = getCookieValueFromResponse(c, cookieName);
  return {
    setCookie,
    cookieValue,
  };
};

// Generate the request context mocks setup as if they have been pre-processed in a valid state.
export const generateMocksWithToken = ({
  cookieName,
  generateCsrfToken,
  validateRequest,
  sessionIdentifier,
}: GenerateMocksWithTokenOptions) => {
  const { mockContext } = generateMocks(sessionIdentifier);

  const csrfToken = generateCsrfToken(mockContext);
  const { setCookie, cookieValue } = setCsrfCookieOnRequest(mockContext, cookieName);
  const decodedCookieValue = decodeURIComponent(cookieValue);

  expect(getCookieFromRequest(cookieName, mockContext)).toBe(decodedCookieValue);

  mockContext.headers[HEADER_KEY] = csrfToken;
  mockContext.request.headers.set(HEADER_KEY, csrfToken);

  // Once a token has been generated, the request should be setup as valid
  expect(validateRequest(mockContext), "mockContext should be valid after being setup with a token").toBe(true);

  return {
    csrfToken,
    cookieValue,
    decodedCookieValue,
    mockContext,
    setCookie,
  };
};
