import { describe, expect, test } from "vitest";
import { checkIfPasswordHasBeenPwned } from "../hibp";

describe.runIf(process.env.RUN_LIVE_HIBP_TESTS === "true")(
	"Live Have I Been Pwned Integration",
	() => {
		test("detects exposed passwords", async () => {
			await expect(checkIfPasswordHasBeenPwned("password")).resolves.toBe(true);
			await expect(checkIfPasswordHasBeenPwned("password123")).resolves.toBe(
				true,
			);
		});

		test("returns false for unexposed random password", async () => {
			await expect(
				checkIfPasswordHasBeenPwned("123934534fjsdkfsjl; mnlpdfs£@!^$&$"),
			).resolves.toBe(false);
		});
	},
);
