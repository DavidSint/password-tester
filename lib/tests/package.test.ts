import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { describe, expect, expectTypeOf, test } from "vitest";
import {
	type PasswordErrorCode,
	type PasswordErrorReport,
	type PasswordReport,
	type PasswordStrength,
	type PasswordStrengthLevel,
	type PasswordStrengthReport,
	type PasswordWarningCode,
	type TestPasswordOptions,
	testPassword,
} from "..";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(currentDir, "../..");

type ExportCondition = {
	types: string;
	default: string;
};

type PackageJson = {
	main: string;
	module: string;
	types: string;
	exports: {
		".": {
			import: ExportCondition;
			require: ExportCondition;
		};
	};
};

describe("Package Exports & Artifacts", () => {
	test("package.json entry points and conditional exports point to existing dist files", () => {
		const pkgPath = path.join(rootDir, "package.json");
		const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as PackageJson;

		const targets = [
			pkg.main,
			pkg.module,
			pkg.types,
			pkg.exports["."].import.types,
			pkg.exports["."].import.default,
			pkg.exports["."].require.types,
			pkg.exports["."].require.default,
		];

		for (const target of targets) {
			const resolved = path.resolve(rootDir, target);
			expect(target.startsWith("./dist/") || target.startsWith("dist/")).toBe(
				true,
			);
			expect(fs.existsSync(resolved)).toBe(true);
		}

		expect(Object.keys(pkg.exports["."].import)[0]).toBe("types");
		expect(Object.keys(pkg.exports["."].require)[0]).toBe("types");
	});
});

describe("TypeScript Declarations & Exported Types", () => {
	test("dist .d.ts and .d.cts declare testPassword and export all public types", () => {
		const dtsFiles = [
			path.join(rootDir, "dist/index.d.ts"),
			path.join(rootDir, "dist/index.d.cts"),
		];
		const expectedExports = [
			"PasswordErrorCode",
			"PasswordErrorReport",
			"PasswordReport",
			"PasswordStrength",
			"PasswordStrengthLevel",
			"PasswordStrengthReport",
			"PasswordWarningCode",
			"TestPasswordOptions",
			"testPassword",
		];

		for (const dtsPath of dtsFiles) {
			const content = fs.readFileSync(dtsPath, "utf8");
			expect(content).toContain("declare function testPassword(");
			for (const symbol of expectedExports) {
				expect(content).toContain(symbol);
			}
		}
	});

	test("public TypeScript types match testPassword signature", () => {
		expectTypeOf(testPassword).toEqualTypeOf<
			(
				password: string,
				options?: TestPasswordOptions,
			) => Promise<PasswordReport>
		>();
		expectTypeOf<
			PasswordReport["strength"]
		>().toEqualTypeOf<PasswordStrength>();
		expectTypeOf<
			PasswordReport["strengthLevel"]
		>().toEqualTypeOf<PasswordStrengthLevel>();
		expectTypeOf<PasswordReport["warningCode"]>().toEqualTypeOf<
			PasswordWarningCode | undefined
		>();
		expectTypeOf<PasswordReport["errorCode"]>().toEqualTypeOf<
			PasswordErrorCode | undefined
		>();

		const report = {} as PasswordReport;
		if (report.errorCode) {
			expectTypeOf(report).toEqualTypeOf<PasswordErrorReport>();
			expectTypeOf(report.strength).toEqualTypeOf<"ERROR">();
			expectTypeOf(report.strengthLevel).toEqualTypeOf<0>();
		} else {
			expectTypeOf(report).toEqualTypeOf<PasswordStrengthReport>();
		}
	});
});

describe("Node.js Module Consumption", () => {
	test("ESM static import and dynamic import() work via package name", () => {
		const script = `
			import { testPassword } from "password-tester";

			const dyn = await import("password-tester");
			const offline = await testPassword("abcdefghijklmnopqrstuvw", {
				enableReUsedPasswordCheck: false,
			});
			const lowEntropyAllowed = await dyn.testPassword("abcdefgh", {
				enableEntropyLowerBound: false,
				enableReUsedPasswordCheck: false,
			});

			globalThis.fetch = async (url) => {
				if (String(url).endsWith("/CBFDA")) {
					return {
						ok: true,
						text: async () => "C6008F9CAB4083784CBD1874F76618D2A97:10\\r\\n",
					};
				}
				return {
					ok: true,
					text: async () => "00000000000000000000000000000000000:1\\r\\n",
				};
			};

			const exposed = await testPassword("password123");
			const clean = await dyn.testPassword("abcdefghijklmnopqrstuvw");

			console.log(JSON.stringify({
				sameFn: testPassword === dyn.testPassword,
				offline,
				lowEntropyAllowed,
				exposed,
				clean,
			}));
		`;

		const output = execFileSync(
			process.execPath,
			["--input-type=module", "-e", script],
			{ cwd: rootDir, encoding: "utf8" },
		);

		const parsed = JSON.parse(output) as {
			sameFn: boolean;
			offline: PasswordReport;
			lowEntropyAllowed: PasswordReport;
			exposed: PasswordReport;
			clean: PasswordReport;
		};

		expect(parsed.sameFn).toBe(true);
		expect(parsed.offline).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
		expect(parsed.lowEntropyAllowed).toEqual({
			strength: "POOR",
			strengthLevel: 1,
			entropy: 24,
		});
		expect(parsed.exposed).toEqual({
			warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
			strength: "POOR",
			strengthLevel: 1,
			entropy: 36.541209043760986,
		});
		expect(parsed.clean).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
	});

	test("CommonJS require() and dynamic import() work via package name", () => {
		const script = `
			const { testPassword } = require("password-tester");

			(async () => {
				const dyn = await import("password-tester");
				const offline = await testPassword("abcdefghijklmnopqrstuvw", {
					enableReUsedPasswordCheck: false,
				});

				globalThis.fetch = async (url) => {
					if (String(url).endsWith("/CBFDA")) {
						return {
							ok: true,
							text: async () => "C6008F9CAB4083784CBD1874F76618D2A97:5\\r\\n",
						};
					}
					return {
						ok: true,
						text: async () => "00000000000000000000000000000000000:1\\r\\n",
					};
				};

				const exposed = await testPassword("password123");
				const clean = await dyn.testPassword("abcdefghijklmnopqrstuvw");

				console.log(JSON.stringify({
					offline,
					exposed,
					clean,
				}));
			})().catch((err) => {
				console.error(err);
				process.exit(1);
			});
		`;

		const output = execFileSync(process.execPath, ["-e", script], {
			cwd: rootDir,
			encoding: "utf8",
		});

		const parsed = JSON.parse(output) as {
			offline: PasswordReport;
			exposed: PasswordReport;
			clean: PasswordReport;
		};

		expect(parsed.offline).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
		expect(parsed.exposed).toEqual({
			warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
			strength: "POOR",
			strengthLevel: 1,
			entropy: 36.541209043760986,
		});
		expect(parsed.clean).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
	});
});

describe("Browser & Web-Standard ESM Consumption", () => {
	test("dist/index.js runs in an isolated Web-API-only context without Node globals", async () => {
		const bundlePath = path.join(rootDir, "dist/index.js");
		const rawCode = fs.readFileSync(bundlePath, "utf8");

		for (const nodeToken of [
			"node:",
			"require(",
			"module.exports",
			"process.",
			"Buffer.",
		]) {
			expect(rawCode).not.toContain(nodeToken);
		}

		const exportStmt = /export\s*\{\s*testPassword\s*\};/;
		expect(rawCode).toMatch(exportStmt);

		const executableCode = rawCode.replace(
			exportStmt,
			"globalThis.__exports = { testPassword };",
		);

		const sandbox: {
			AbortController: typeof AbortController;
			clearTimeout: typeof clearTimeout;
			crypto: Crypto;
			setTimeout: typeof setTimeout;
			TextEncoder: typeof TextEncoder;
			fetch: (
				url: string,
			) => Promise<{ ok: boolean; text: () => Promise<string> }>;
			__exports?: { testPassword: typeof testPassword };
		} = {
			AbortController: globalThis.AbortController,
			clearTimeout: globalThis.clearTimeout,
			crypto: globalThis.crypto,
			setTimeout: globalThis.setTimeout,
			TextEncoder: globalThis.TextEncoder,
			fetch: async (url: string) => {
				if (url.endsWith("/CBFDA")) {
					return {
						ok: true,
						text: async () => "C6008F9CAB4083784CBD1874F76618D2A97:7\r\n",
					};
				}
				return {
					ok: true,
					text: async () => "00000000000000000000000000000000000:1\r\n",
				};
			},
		};

		vm.runInNewContext(executableCode, sandbox);
		expect(sandbox.__exports?.testPassword).toBeTypeOf("function");

		const browserTestPassword = sandbox.__exports?.testPassword;
		if (!browserTestPassword) {
			throw new Error("Expected browserTestPassword export in VM sandbox");
		}

		const offlineReport = await browserTestPassword("abcdefghijklmnopqrstuvw", {
			enableReUsedPasswordCheck: false,
		});
		expect(offlineReport).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});

		const exposedReport = await browserTestPassword("password123");
		expect(exposedReport).toEqual({
			warningCode: "PASSWORD_PREVIOUSLY_EXPOSED",
			strength: "POOR",
			strengthLevel: 1,
			entropy: 36.541209043760986,
		});

		const cleanReport = await browserTestPassword("abcdefghijklmnopqrstuvw");
		expect(cleanReport).toEqual({
			strength: "EXCELLENT",
			strengthLevel: 5,
			entropy: 104.0419249893113,
		});
	});

	test("examples/html/index.html imports testPassword from dist/index.js", () => {
		const htmlPath = path.join(rootDir, "examples/html/index.html");
		const htmlContent = fs.readFileSync(htmlPath, "utf8");

		const match = htmlContent.match(
			/import\s*\{\s*testPassword\s*\}\s*from\s*['"]([^'"]+)['"]/,
		);
		expect(match).not.toBeNull();

		const importPath = match?.[1];
		expect(importPath).toBe("../../dist/index.js");

		if (importPath) {
			const resolved = path.resolve(path.dirname(htmlPath), importPath);
			expect(resolved).toBe(path.join(rootDir, "dist/index.js"));
			expect(fs.existsSync(resolved)).toBe(true);
		}
	});
});
