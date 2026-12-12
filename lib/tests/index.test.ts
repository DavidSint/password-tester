import { afterEach, describe, expect, test, vi } from "vitest";
import { testPassword } from "..";

afterEach(() => {
	vi.restoreAllMocks();
});

describe("Entropy Scenarios", () => {
	test('only alphabetical "test" entropy', async () => {
		expect(
			(await testPassword("test", { enableReUsedPasswordCheck: false }))
				.entropy,
		).toBe(6.339850002884624);
	});
	test('alphanumeric "test123" entropy', async () => {
		expect(
			(await testPassword("test123", { enableReUsedPasswordCheck: false }))
				.entropy,
		).toBe(18.094737505048094);
	});
	test('alphanumeric and symbol "test123!" entropy', async () => {
		expect(
			(await testPassword("test123!", { enableReUsedPasswordCheck: false }))
				.entropy,
		).toBe(22.458839376460833);
	});
	test('alphanumeric and symbols "test123!@" entropy', async () => {
		expect(
			(await testPassword("test123!@", { enableReUsedPasswordCheck: false }))
				.entropy,
		).toBe(27);
	});
	test('alphanumeric, symbols and emoji "test123!@a❤️" entropy', async () => {
		expect(
			(await testPassword("test123!@a❤️", { enableReUsedPasswordCheck: false }))
				.entropy,
		).toBe(41.513179423647564);
	});
	test("same chars repeated has incremental entropy", async () => {
		const singleCharEntropy = (
			await testPassword("12", { enableReUsedPasswordCheck: false })
		).entropy;
		const doubleCharEntropy = (
			await testPassword("121", { enableReUsedPasswordCheck: false })
		).entropy;
		const tripleCharEntropy = (
			await testPassword("1212", { enableReUsedPasswordCheck: false })
		).entropy;

		expect(doubleCharEntropy).toBe(singleCharEntropy + 1);
		expect(tripleCharEntropy).toBe(doubleCharEntropy + 1);
	});
});

describe("Strength Level", () => {
	test("poor strength level", async () => {
		const poorStrengthLevelReport = await testPassword("abcdefghi", {
			enableReUsedPasswordCheck: false,
		});
		expect(poorStrengthLevelReport.entropy).toBeLessThan(30);
		expect(poorStrengthLevelReport).toMatchObject({
			strength: "POOR",
			strengthLevel: 1,
		});
	});
	test("fair strength level", async () => {
		const fairStrengthLevelReport = await testPassword("abcdefghij", {
			enableReUsedPasswordCheck: false,
		});
		expect(fairStrengthLevelReport.entropy).toBeGreaterThan(30);
		expect(fairStrengthLevelReport.entropy).toBeLessThan(60);
		expect(fairStrengthLevelReport).toMatchObject({
			strength: "FAIR",
			strengthLevel: 2,
		});
	});
	test("good strength level", async () => {
		const goodStrengthLevelReport = await testPassword("abcdefghijklmnopqr", {
			enableReUsedPasswordCheck: false,
		});
		expect(goodStrengthLevelReport.entropy).toBeGreaterThanOrEqual(60);
		expect(goodStrengthLevelReport.entropy).toBeLessThan(80);
		expect(goodStrengthLevelReport).toMatchObject({
			strength: "GOOD",
			strengthLevel: 3,
		});
	});
	test("very good strength level", async () => {
		const veryGoodStrengthLevelReport = await testPassword(
			"abcdefghijklmnopqrstuv",
			{ enableReUsedPasswordCheck: false },
		);
		expect(veryGoodStrengthLevelReport.entropy).toBeGreaterThanOrEqual(80);
		expect(veryGoodStrengthLevelReport.entropy).toBeLessThan(100);
		expect(veryGoodStrengthLevelReport).toMatchObject({
			strength: "VERY_GOOD",
			strengthLevel: 4,
		});
	});
	test("excellent strength level", async () => {
		const excellentStrengthLevelReport = await testPassword(
			"abcdefghijklmnopqrstuvw",
			{ enableReUsedPasswordCheck: false },
		);
		expect(excellentStrengthLevelReport.entropy).toBeGreaterThan(100);
		expect(excellentStrengthLevelReport).toMatchObject({
			strength: "EXCELLENT",
			strengthLevel: 5,
		});
	});
});

describe("Rule Error Scenarios", () => {
	test("less than 8 characters", async () => {
		const minCharsNotMetPasswordReport = await testPassword("test123", {
			enableReUsedPasswordCheck: false,
		});
		expect(minCharsNotMetPasswordReport).toEqual({
			errorCode: "MIN_CHARS_NOT_MET",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 18.094737505048094,
		});
	});
	test("blank password", async () => {
		const minCharsNotMetPasswordReport = await testPassword("", {
			enableReUsedPasswordCheck: false,
		});
		expect(minCharsNotMetPasswordReport).toEqual({
			errorCode: "MIN_CHARS_NOT_MET",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 0,
		});
	});
	test("low entropy password", async () => {
		const lowEntropyPasswordReport = await testPassword("abcdefgh", {
			enableReUsedPasswordCheck: false,
		});
		expect(lowEntropyPasswordReport).toEqual({
			errorCode: "ENTROPY_TOO_LOW",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 24,
		});
	});
	test("failed reused password request returns error", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: false,
		} as Response);

		const reusedPasswordReportWithError = await testPassword("password123");

		expect(reusedPasswordReportWithError).toEqual({
			errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 36.541209043760986,
		});
	});
	test("failed reused password request is allowed, but returns warning", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: false,
		} as Response);

		const reusedPasswordReportWithError = await testPassword("password123", {
			requireReUsedPasswordCheckSuccess: false,
		});

		expect(reusedPasswordReportWithError).toEqual({
			warningCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "FAIR",
			strengthLevel: 2,
			entropy: 36.541209043760986,
		});
	});
	test("no errorCode if no errors", async () => {
		const report = await testPassword("abcdefghijklmnopqrstuvw", {
			enableReUsedPasswordCheck: false,
		});
		expect(report.errorCode).toBeUndefined();
	});
});

describe("Thrown Error Scenarios", () => {
	test("password must be string", async () => {
		const res = async () =>
			await testPassword({ test: 1 } as unknown as string);
		await expect(res).rejects.toThrowError("Password must be string");
	});
	test("non-string primitives throw password must be string", async () => {
		await expect(testPassword(null as unknown as string)).rejects.toThrowError(
			"Password must be string",
		);
		await expect(
			testPassword(undefined as unknown as string),
		).rejects.toThrowError("Password must be string");
		await expect(testPassword(123 as unknown as string)).rejects.toThrowError(
			"Password must be string",
		);
	});
});

describe("Re-Used Password Check", () => {
	test("password is POOR with warning if reused", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "C6008F9CAB4083784CBD1874F76618D2A97:42\r\n",
		} as Response);

		const report = await testPassword("password123");
		expect(report).toMatchObject({
			warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
			strength: "POOR",
			strengthLevel: 1,
		});
	});
	test("when allowed by options, password does not error if reused request failure occurs, but warning code is returned", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: false,
		} as Response);

		const report = await testPassword("password123", {
			requireReUsedPasswordCheckSuccess: false,
		});
		expect(report).toMatchObject({
			warningCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "FAIR",
			strengthLevel: 2,
		});
	});
	test("password errors if reused and request failure is not allowed", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: false,
		} as Response);

		const report = await testPassword("password123");
		expect(report).toMatchObject({
			errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "ERROR",
			strengthLevel: 0,
		});
	});
	test("network rejection with requireReUsedPasswordCheckSuccess false returns warning", async () => {
		vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
			new Error("Network failure"),
		);

		const report = await testPassword("password123", {
			requireReUsedPasswordCheckSuccess: false,
		});
		expect(report).toEqual({
			warningCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "FAIR",
			strengthLevel: 2,
			entropy: 36.541209043760986,
		});
	});
	test("network rejection with default options returns error", async () => {
		vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
			new Error("Network failure"),
		);

		const report = await testPassword("password123");
		expect(report).toEqual({
			errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 36.541209043760986,
		});
	});
	test("clean HIBP response returns calculated strength without warning or error", async () => {
		const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
			ok: true,
			text: async () => "00000000000000000000000000000000000:1\r\n",
		} as Response);

		const withFalseStrict = await testPassword("abcdefghijklmnopqrstuvw", {
			requireReUsedPasswordCheckSuccess: false,
		});
		const withEmptyOptions = await testPassword("abcdefghijklmnopqrstuvw", {});
		const withUndefinedOptions = await testPassword(
			"abcdefghijklmnopqrstuvw",
			undefined,
		);
		const withOmittedOptions = await testPassword("abcdefghijklmnopqrstuvw");

		const expected = {
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		};
		expect(withFalseStrict).toEqual(expected);
		expect(withEmptyOptions).toEqual(expected);
		expect(withUndefinedOptions).toEqual(expected);
		expect(withOmittedOptions).toEqual(expected);
		expect(withFalseStrict.warningCode).toBeUndefined();
		expect(withFalseStrict.errorCode).toBeUndefined();
		expect(fetchSpy).toHaveBeenCalledTimes(4);
	});
});

describe("API Usage Modes", () => {
	test("offline mode does not invoke fetch", async () => {
		const fetchSpy = vi.spyOn(globalThis, "fetch");

		const report = await testPassword("abcdefghijklmnopqrstuvw", {
			enableReUsedPasswordCheck: false,
		});

		expect(fetchSpy).not.toHaveBeenCalled();
		expect(report).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
	});
	test("low entropy permitted mode allows low entropy passwords of at least 8 chars", async () => {
		const lowEntropyReport = await testPassword("abcdefgh", {
			enableEntropyLowerBound: false,
			enableReUsedPasswordCheck: false,
		});
		expect(lowEntropyReport).toEqual({
			strength: "POOR",
			strengthLevel: 1,
			entropy: 24,
		});
		expect(lowEntropyReport.errorCode).toBeUndefined();

		const zeroEntropyReport = await testPassword("aaaaaaaa", {
			enableEntropyLowerBound: false,
			enableReUsedPasswordCheck: false,
		});
		expect(zeroEntropyReport).toEqual({
			strength: "POOR",
			strengthLevel: 1,
			entropy: 0,
		});
	});
	test("low entropy permitted mode still enforces minimum character length", async () => {
		const report = await testPassword("test123", {
			enableEntropyLowerBound: false,
			enableReUsedPasswordCheck: false,
		});
		expect(report).toEqual({
			errorCode: "MIN_CHARS_NOT_MET",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 18.094737505048094,
		});
	});
	test("low entropy permitted mode still runs HIBP check when enabled", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "12A0743502B322E93A015BCF868E324D56A:12\r\n",
		} as Response);

		const report = await testPassword("abcdefgh", {
			enableEntropyLowerBound: false,
		});
		expect(report).toEqual({
			warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
			strength: "POOR",
			strengthLevel: 1,
			entropy: 24,
		});
	});
	test("long passphrase returns finite entropy without overflowing", async () => {
		const passphrase =
			"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(
				3,
			);
		const report = await testPassword(passphrase, {
			enableReUsedPasswordCheck: false,
		});

		expect(Number.isFinite(report.entropy)).toBe(true);
		expect(report.entropy).toBeGreaterThan(1000);
		expect(report).toMatchObject({
			strength: "EXCELLENT",
			strengthLevel: 5,
		});
	});
	test("counts Unicode surrogate-pair emoji by code point rather than UTF-16 code unit", async () => {
		const fourEmojiReport = await testPassword("😀😀😀😀", {
			enableReUsedPasswordCheck: false,
		});
		expect(fourEmojiReport).toEqual({
			errorCode: "MIN_CHARS_NOT_MET",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 0,
		});

		const eightUniqueEmojiReport = await testPassword("😀😁😂😃😄😅😆😇", {
			enableReUsedPasswordCheck: false,
			enableEntropyLowerBound: false,
		});
		expect(eightUniqueEmojiReport).toEqual({
			strength: "POOR",
			strengthLevel: 1,
			entropy: 24,
		});
	});
	test("reUsedPasswordCheckTimeoutMs aborts hanging HIBP request", async () => {
		vi.spyOn(globalThis, "fetch").mockImplementation(
			(_input, init) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener(
						"abort",
						() => reject(init.signal?.reason ?? new Error("Aborted")),
						{ once: true },
					);
				}),
		);

		const strictReport = await testPassword("password123", {
			reUsedPasswordCheckTimeoutMs: 10,
		});
		expect(strictReport).toEqual({
			errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 36.541209043760986,
		});

		const lenientReport = await testPassword("password123", {
			reUsedPasswordCheckTimeoutMs: 10,
			requireReUsedPasswordCheckSuccess: false,
		});
		expect(lenientReport).toEqual({
			warningCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "FAIR",
			strengthLevel: 2,
			entropy: 36.541209043760986,
		});
	});
	test("caller AbortSignal cancels HIBP check", async () => {
		const controller = new AbortController();
		controller.abort(new Error("User cancelled"));

		vi.spyOn(globalThis, "fetch").mockImplementation((_input, init) =>
			Promise.reject(init?.signal?.reason ?? new Error("Aborted")),
		);

		const report = await testPassword("password123", {
			signal: controller.signal,
		});
		expect(report).toEqual({
			errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
			strength: "ERROR",
			strengthLevel: 0,
			entropy: 36.541209043760986,
		});
	});
});
