import {
	type MockedFunction,
	afterEach,
	describe,
	expect,
	test,
	vi,
} from "vitest";
import { checkIfPasswordHasBeenPwned, createSha1Hash } from "../hibp";

afterEach(() => {
	vi.restoreAllMocks();
});

describe("Have I Been Pwned", () => {
	test("password been reused", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n",
		} as Response);

		expect(await checkIfPasswordHasBeenPwned("password")).toBe(true);
	});
	test("password not been reused", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "00000000000000000000000000000000000:1\r\n",
		} as Response);

		expect(
			await checkIfPasswordHasBeenPwned("123934534fjsdkfsjl; mnlpdfs£@!^$&$"),
		).toBe(false);
	});
	test("throw an error if unable to access Have I Been Pwned", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: false,
		} as Response);

		await expect(checkIfPasswordHasBeenPwned("password123")).rejects.toThrow(
			"Unable to access Have I Been Pwned",
		);
	});
	test("sends k-anonymity prefix, Add-Padding header, and AbortSignal", async () => {
		const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n",
		} as Response);

		await expect(checkIfPasswordHasBeenPwned("password")).resolves.toBe(true);
		expect(fetchSpy).toHaveBeenCalledWith(
			"https://api.pwnedpasswords.com/range/5BAA6",
			{
				headers: {
					"Add-Padding": "true",
				},
				signal: expect.any(AbortSignal),
			},
		);
	});
	test("ignores padded entries with count 0", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n",
		} as Response);

		await expect(checkIfPasswordHasBeenPwned("password")).resolves.toBe(false);
	});
	test("supports LF line endings when matching exposed suffix", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () =>
				"00000000000000000000000000000000000:1\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\n",
		} as Response);

		await expect(checkIfPasswordHasBeenPwned("password")).resolves.toBe(true);
	});
	test("rejects when fetch throws a network error", async () => {
		vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(
			new Error("Network error"),
		);

		await expect(checkIfPasswordHasBeenPwned("password")).rejects.toThrow(
			"Network error",
		);
	});
	test("ignores malformed lines without count separator or non-numeric count", async () => {
		vi.spyOn(globalThis, "fetch").mockResolvedValueOnce({
			ok: true,
			text: async () =>
				"1E4C9B93F3F0682250B6CF8331B7EE68FD8\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:invalid\r\n",
		} as Response);

		await expect(checkIfPasswordHasBeenPwned("password")).resolves.toBe(false);
	});
	test("rejects when timeoutMs expires", async () => {
		vi.spyOn(globalThis, "fetch").mockImplementationOnce(
			(_input, init) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener(
						"abort",
						() => reject(init.signal?.reason ?? new Error("Aborted")),
						{ once: true },
					);
				}),
		);

		await expect(
			checkIfPasswordHasBeenPwned("password", { timeoutMs: 10 }),
		).rejects.toThrow("Have I Been Pwned request timed out");
	});
	test("rejects when external AbortSignal aborts pre-request or mid-request", async () => {
		const preAborted = new AbortController();
		preAborted.abort(new Error("Pre-aborted"));
		const fetchSpy = vi.spyOn(globalThis, "fetch");

		await expect(
			checkIfPasswordHasBeenPwned("password", { signal: preAborted.signal }),
		).rejects.toThrow("Pre-aborted");
		expect(fetchSpy).not.toHaveBeenCalled();

		const midController = new AbortController();
		let markFetchStarted!: () => void;
		const fetchStarted = new Promise<void>((resolve) => {
			markFetchStarted = resolve;
		});

		fetchSpy.mockImplementationOnce(
			(_input, init) =>
				new Promise((_resolve, reject) => {
					markFetchStarted();
					if (init?.signal?.aborted) {
						reject(init.signal.reason ?? new Error("Aborted"));
						return;
					}
					init?.signal?.addEventListener(
						"abort",
						() => reject(init.signal?.reason ?? new Error("Aborted")),
						{ once: true },
					);
				}),
		);

		const pending = checkIfPasswordHasBeenPwned("password", {
			signal: midController.signal,
		});
		await fetchStarted;
		midController.abort(new Error("Mid-aborted"));
		await expect(pending).rejects.toThrow("Mid-aborted");
	});
});

describe("createSha1 Tests", () => {
	test("non-node web crypto API hash", async () => {
		const cryptoSafeBox = globalThis.crypto;

		Object.defineProperty(globalThis, "crypto", {
			value: {
				getRandomValues: vi
					.fn()
					.mockImplementation(async () => new ArrayBuffer(16)),
				randomUUID: vi.fn() as MockedFunction<typeof cryptoSafeBox.randomUUID>,
				subtle: {
					...cryptoSafeBox?.subtle,
					digest: vi.fn().mockImplementation(async () => new ArrayBuffer(16)),
				},
			},
			writable: true,
		});

		await createSha1Hash("123934534f");

		expect(globalThis.crypto.subtle.digest).toHaveBeenCalled();

		globalThis.crypto = cryptoSafeBox;
	});

	test("node web crypto API hash", async () => {
		const hash = await createSha1Hash("123934534f");
		expect(hash).toBe("180ecb35aebc323070f67bb14a5eced920e6d242");
	});
});
