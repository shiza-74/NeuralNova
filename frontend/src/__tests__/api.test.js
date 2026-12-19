import { http, errorMessage, tokens, setLoggedOutHandler } from "../api.js";

// A fake network layer for axios: answers are taken from `answers` in order
function fakeAdapter(answers, seen) {
  return async (config) => {
    seen.push({ url: config.url, auth: config.headers.Authorization });
    const [status, body] = answers.shift();
    const response = { data: body, status, statusText: "", headers: {}, config };
    if (status >= 400) {
      const error = new Error(`status ${status}`);
      error.config = config;
      error.response = response;
      throw error;
    }
    return response;
  };
}

beforeEach(() => sessionStorage.clear());

test("error messages are readable", () => {
  expect(errorMessage({ response: { data: { message: "Wrong username or password." }, status: 401 } }))
    .toBe("Wrong username or password.");
  expect(errorMessage({})).toBe("Cannot reach the backend. Is uvicorn running?");
  expect(errorMessage({ response: { status: 500, data: {} } })).toBe("Error 500");
});

test("the access token is sent with every call", async () => {
  tokens.save({ access_token: "A1", refresh_token: "R1", username: "admin" });
  const seen = [];
  http.defaults.adapter = fakeAdapter([[200, { status: "ok", data: 1 }]], seen);
  await http.get("/api/stats");
  expect(seen[0].auth).toBe("Bearer A1");
});

test("an expired token is renewed once and the call repeated", async () => {
  tokens.save({ access_token: "OLD", refresh_token: "R1", username: "admin" });
  const seen = [];
  http.defaults.adapter = fakeAdapter([
    [401, { status: "error", error_code: "TOKEN_EXPIRED" }],
    [200, { status: "ok", data: "stats" }],
  ], seen);
  const axios = (await import("axios")).default;
  const refresh = vi.spyOn(axios, "post").mockResolvedValue({ data: { data: { access_token: "NEW" } } });
  const response = await http.get("/api/stats");
  expect(response.data.data).toBe("stats");
  expect(refresh).toHaveBeenCalledWith("/api/auth/refresh", { refresh_token: "R1" });
  expect(seen.map((s) => s.auth)).toEqual(["Bearer OLD", "Bearer NEW"]);
  refresh.mockRestore();
});

test("a wrong token logs the user out", async () => {
  tokens.save({ access_token: "BAD", refresh_token: "R1", username: "admin" });
  const loggedOut = vi.fn();
  setLoggedOutHandler(loggedOut);
  http.defaults.adapter = fakeAdapter([[401, { status: "error", error_code: "INVALID_TOKEN" }]], []);
  await expect(http.get("/api/stats")).rejects.toThrow();
  expect(loggedOut).toHaveBeenCalled();
  expect(tokens.access).toBeNull();
});
