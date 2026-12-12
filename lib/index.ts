import {
	type PasswordReport,
	type PasswordWarningCode,
	type TestPasswordOptions,
	calculatePasswordEntropy,
	calculateStrengthLevel,
	countPasswordCharacters,
	getOptions,
	mapStrengthLevelToEnum,
} from "./helpers";
import { checkIfPasswordHasBeenPwned } from "./hibp";

export type {
	PasswordErrorCode,
	PasswordErrorReport,
	PasswordReport,
	PasswordStrength,
	PasswordStrengthLevel,
	PasswordStrengthReport,
	PasswordWarningCode,
	TestPasswordOptions,
} from "./helpers";

export async function testPassword(
	password: string,
	options?: TestPasswordOptions,
): Promise<PasswordReport> {
	if (typeof password !== "string") {
		throw new Error("Password must be string");
	}

	const {
		enableEntropyLowerBound,
		enableReUsedPasswordCheck,
		requireReUsedPasswordCheckSuccess,
		reUsedPasswordCheckTimeoutMs,
		signal,
	} = getOptions(options);

	const LOWER_ALLOWED_ENTROPY = 25;

	const entropy = calculatePasswordEntropy(password);

	if (countPasswordCharacters(password) < 8) {
		return {
			errorCode: "MIN_CHARS_NOT_MET",
			strength: "ERROR",
			strengthLevel: 0,
			entropy,
		};
	}

	if (enableEntropyLowerBound && entropy <= LOWER_ALLOWED_ENTROPY) {
		return {
			errorCode: "ENTROPY_TOO_LOW",
			strength: "ERROR",
			strengthLevel: 0,
			entropy,
		};
	}

	let warningCode: PasswordWarningCode | undefined;
	if (enableReUsedPasswordCheck) {
		try {
			const hasBeenPreviouslyPwned = await checkIfPasswordHasBeenPwned(
				password,
				{
					timeoutMs: reUsedPasswordCheckTimeoutMs,
					signal,
				},
			);
			if (hasBeenPreviouslyPwned) {
				return {
					warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
					strength: "POOR",
					strengthLevel: 1,
					entropy,
				};
			}
		} catch {
			if (requireReUsedPasswordCheckSuccess) {
				return {
					errorCode: "FAILED_TO_CHECK_PASSWORD_REUSE",
					strength: "ERROR",
					strengthLevel: 0,
					entropy,
				};
			}
			warningCode = "FAILED_TO_CHECK_PASSWORD_REUSE";
		}
	}

	const strengthLevel = calculateStrengthLevel(entropy);

	const result: PasswordReport = {
		strength: mapStrengthLevelToEnum(strengthLevel),
		strengthLevel: strengthLevel,
		entropy,
	};
	if (warningCode) {
		result.warningCode = warningCode;
	}
	return result;
}
