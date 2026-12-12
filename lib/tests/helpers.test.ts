import { describe, expect, test } from "vitest";
import {
	calculateStrengthLevel,
	countPasswordCharacters,
	mapStrengthLevelToEnum,
} from "../helpers";

describe("Map Strength Level To Enum", () => {
	test("Less than 1 (0) returns ERROR", () => {
		expect(mapStrengthLevelToEnum(0)).toBe("ERROR");
	});
});

describe("Calculate Strength Level Boundaries", () => {
	test("maps entropy thresholds accurately", () => {
		expect(calculateStrengthLevel(29.99)).toBe(1);
		expect(calculateStrengthLevel(30)).toBe(2);
		expect(calculateStrengthLevel(59.99)).toBe(2);
		expect(calculateStrengthLevel(60)).toBe(3);
		expect(calculateStrengthLevel(79.99)).toBe(3);
		expect(calculateStrengthLevel(80)).toBe(4);
		expect(calculateStrengthLevel(99.99)).toBe(4);
		expect(calculateStrengthLevel(100)).toBe(5);
	});
});

describe("Count Password Characters", () => {
	test("counts Unicode code points for ASCII and surrogate-pair emoji", () => {
		expect(countPasswordCharacters("test1234")).toBe(8);
		expect(countPasswordCharacters("😀😀😀😀")).toBe(4);
		expect(countPasswordCharacters("😀😁😂😃😄😅😆😇")).toBe(8);
	});
});
