import { defineConfig } from 'vitest/config';

export default defineConfig({
	test: {
		globals: true,
		environment: 'node',
		include: ['src/**/*.spec.ts', 'test/**/*.spec.ts'],
		coverage: {
			provider: 'v8',
			include: ['src/**/*.ts'],
			// main.ts는 process를 연결만 하는 진입점이다(동작은 cli/run.ts)
			exclude: ['src/main.ts'],
			// 4지표 90% 미만이면 pnpm test가 실패한다. 근거는 루트 CLAUDE.md "완료 기준".
			thresholds: { lines: 90, branches: 90, functions: 90, statements: 90 },
		},
	},
});
