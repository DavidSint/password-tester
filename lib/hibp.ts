export type CheckPwnedOptions = {
	timeoutMs?: number;
	signal?: AbortSignal;
};

export async function createSha1Hash(password: string): Promise<string> {
	const encodedData = new TextEncoder().encode(password);
	const buffer = await crypto.subtle.digest("SHA-1", encodedData);
	const hashArray = Array.from(new Uint8Array(buffer));
	const hashHex = hashArray
		.map((byte) => byte.toString(16).padStart(2, "0"))
		.join("");
	return hashHex;
}

const BASE_URL = "https://api.pwnedpasswords.com/range";

export async function checkIfPasswordHasBeenPwned(
	password: string,
	options?: CheckPwnedOptions,
): Promise<boolean> {
	const externalSignal = options?.signal;
	if (externalSignal?.aborted) {
		throw externalSignal.reason ?? new Error("Request aborted");
	}

	const sha1Hash = (await createSha1Hash(password)).toUpperCase();
	const sha1HashPrefix = sha1Hash.substring(0, 5);
	const sha1HashSuffix = sha1Hash.substring(5);

	const controller = new AbortController();
	const onExternalAbort = (): void => {
		controller.abort(externalSignal?.reason);
	};

	if (externalSignal) {
		if (externalSignal.aborted) {
			throw externalSignal.reason ?? new Error("Request aborted");
		}
		externalSignal.addEventListener("abort", onExternalAbort, { once: true });
	}

	let timeoutId: ReturnType<typeof setTimeout> | undefined;
	if (options?.timeoutMs !== undefined && options.timeoutMs > 0) {
		timeoutId = setTimeout(() => {
			controller.abort(new Error("Have I Been Pwned request timed out"));
		}, options.timeoutMs);
	}

	let data: string;
	try {
		const res = await fetch(`${BASE_URL}/${sha1HashPrefix}`, {
			headers: {
				"Add-Padding": "true",
			},
			signal: controller.signal,
		});
		if (!res.ok) {
			throw new Error("Unable to access Have I Been Pwned");
		}
		data = await res.text();
	} finally {
		if (timeoutId !== undefined) {
			clearTimeout(timeoutId);
		}
		if (externalSignal) {
			externalSignal.removeEventListener("abort", onExternalAbort);
		}
	}

	const passwordSuffixHashes: string[] = data.split(/\r?\n/);

	const passwordHashIsPresent = passwordSuffixHashes.find(
		(hashEntry: string) => {
			const [suffix, count] = hashEntry.trim().split(":");
			return suffix === sha1HashSuffix && Number(count) > 0;
		},
	);
	return !!passwordHashIsPresent;
}
