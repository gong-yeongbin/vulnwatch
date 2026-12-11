import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	test: {
		globals: true,
		environment: 'node',
		include: ['src/**/*.spec.ts'],
		// vulnwatch_test database를 만들고 마이그레이션한다(test/global-setup.ts)
		globalSetup: ['./test/global-setup.ts'],
		setupFiles: ['./test/setup.ts'],
		// adapters 통합 테스트가 같은 vulnwatch_test database의 테이블(vulnerabilities)을 비우고 쓴다. 파일끼리 섞이지 않게 차례로 돈다
		fileParallelism: false,
		coverage: {
			provider: 'v8',
			include: ['src/**/*.ts'],
			// src/generated는 prisma generate가 만든 코드다(직접 쓴 코드가 아니다)
			exclude: ['src/**/*.module.ts', 'src/main.ts', 'src/main.import-osv.ts', 'src/generated/**'],
			// 4지표 90% 미만이면 pnpm test가 실패한다. 근거는 루트 CLAUDE.md "완료 기준".
			thresholds: { lines: 90, branches: 90, functions: 90, statements: 90 },
		},
	},
	resolve: {
		alias: {
			'@': fileURLToPath(new URL('./src', import.meta.url)),
		},
	},
	// Vitest의 기본 변환기(esbuild)는 emitDecoratorMetadata를 지원하지 않아
	// NestJS DI가 생성자 타입을 읽지 못한다. SWC로 데코레이터 메타데이터를 내보낸다.
	plugins: [
		swc.vite({
			module: { type: 'es6' },
			jsc: {
				parser: { syntax: 'typescript', decorators: true },
				transform: { legacyDecorator: true, decoratorMetadata: true },
				target: 'es2022',
			},
		}),
	],
});
