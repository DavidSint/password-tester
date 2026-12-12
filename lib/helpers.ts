export type PasswordErrorCode =
	| "MIN_CHARS_NOT_MET"
	| "ENTROPY_TOO_LOW"
	| "FAILED_TO_CHECK_PASSWORD_REUSE";

export type PasswordWarningCode =
	| "PASSWORD_PREVIOUSLY_EXPOSED"
	| "FAILED_TO_CHECK_PASSWORD_REUSE";

export type PasswordStrength =
	| "EXCELLENT"
	| "VERY_GOOD"
	| "GOOD"
	| "FAIR"
	| "POOR"
	| "ERROR";

export type PasswordStrengthLevel = 5 | 4 | 3 | 2 | 1 | 0;

export type PasswordErrorReport = {
	strength: "ERROR";
	strengthLevel: 0;
	entropy: number;
	errorCode: PasswordErrorCode;
	warningCode?: undefined;
};

export type PasswordStrengthReport = {
	strength: Exclude<PasswordStrength, "ERROR">;
	strengthLevel: Exclude<PasswordStrengthLevel, 0>;
	entropy: number;
	warningCode?: PasswordWarningCode;
	errorCode?: undefined;
};

export type PasswordReport = PasswordErrorReport | PasswordStrengthReport;

export type TestPasswordOptions = {
	enableEntropyLowerBound?: boolean;
	enableReUsedPasswordCheck?: boolean;
	requireReUsedPasswordCheckSuccess?: boolean;
	reUsedPasswordCheckTimeoutMs?: number;
	signal?: AbortSignal;
};

export const DEFAULT_REUSED_PASSWORD_CHECK_TIMEOUT_MS: number = 5000;

type CalculatedTestPasswordOptions = {
	enableEntropyLowerBound: boolean;
	enableReUsedPasswordCheck: boolean;
	requireReUsedPasswordCheckSuccess: boolean;
	reUsedPasswordCheckTimeoutMs: number;
	signal?: AbortSignal;
};

export function mapStrengthLevelToEnum(
	level: Exclude<PasswordStrengthLevel, 0>,
): Exclude<PasswordStrength, "ERROR">;
export function mapStrengthLevelToEnum(
	level: PasswordStrengthLevel,
): PasswordStrength;
export function mapStrengthLevelToEnum(
	level: PasswordStrengthLevel,
): PasswordStrength {
	if (level >= 5) {
		return "EXCELLENT";
	}
	if (level === 4) {
		return "VERY_GOOD";
	}
	if (level === 3) {
		return "GOOD";
	}
	if (level === 2) {
		return "FAIR";
	}
	if (level === 1) {
		return "POOR";
	}
	return "ERROR";
}

export function countPasswordCharacters(password: string): number {
	return Array.from(password).length;
}

export function calculatePasswordEntropy(password: string): number {
	const characters = Array.from(password);
	const charsetSize = new Set(characters).size;
	const combinations = charsetSize ** characters.length;
	if (Number.isFinite(combinations)) {
		return Math.log2(combinations);
	}
	return characters.length * Math.log2(charsetSize);
}

export function calculateStrengthLevel(
	entropy: number,
): Exclude<PasswordStrengthLevel, 0> {
	if (entropy >= 100) {
		return 5;
	}
	if (entropy >= 80) {
		return 4;
	}
	if (entropy >= 60) {
		return 3;
	}
	if (entropy >= 30) {
		return 2;
	}
	return 1;
}

export function getOptions(
	options: TestPasswordOptions | undefined,
): CalculatedTestPasswordOptions {
	const enableEntropyLowerBound = options?.enableEntropyLowerBound ?? true;
	const enableReUsedPasswordCheck = options?.enableReUsedPasswordCheck ?? true;
	const requireReUsedPasswordCheckSuccess =
		options?.requireReUsedPasswordCheckSuccess ?? true;
	const reUsedPasswordCheckTimeoutMs =
		options?.reUsedPasswordCheckTimeoutMs ??
		DEFAULT_REUSED_PASSWORD_CHECK_TIMEOUT_MS;
	return {
		enableEntropyLowerBound,
		enableReUsedPasswordCheck,
		requireReUsedPasswordCheckSuccess,
		reUsedPasswordCheckTimeoutMs,
		signal: options?.signal,
	};
}
