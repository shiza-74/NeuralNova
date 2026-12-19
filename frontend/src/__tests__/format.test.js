import { bytes, endpoint, number, percent, protocolName, formatTime, formatMinute } from "../format.js";
import { socketUrl } from "../live.jsx";

test("numbers and percentages", () => {
  expect(percent(0.9734)).toBe("97.3%");
  expect(percent(null)).toBe("-");
  expect(number(131478)).toBe("131,478");
  expect(bytes(200704)).toBe("196.0 KB");
  expect(bytes(512)).toBe("512 B");
});

test("network values", () => {
  expect(protocolName(6)).toBe("TCP");
  expect(protocolName(17)).toBe("UDP");
  expect(endpoint("10.0.0.1", 443)).toBe("10.0.0.1:443");
  expect(endpoint("10.0.0.1", null)).toBe("10.0.0.1");
  expect(formatTime(null)).toBe("-");
  expect(formatTime("not a date")).toBe("-");
});

test("websocket address follows the page address", () => {
  expect(socketUrl("a b", { protocol: "http:", host: "localhost:3000" })).toBe("ws://localhost:3000/ws/alerts?token=a%20b");
  expect(socketUrl("t", { protocol: "https:", host: "x.org" })).toBe("wss://x.org/ws/alerts?token=t");
});

test("chart times use the 24-hour clock", () => {
  const d = new Date(2026, 11, 19, 13, 5);
  expect(formatMinute(d.toISOString())).toBe("13:05");
});
