import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const fixturePath = (...parts: string[]) => join(__dirname, ...parts);
export const readFixture = (...parts: string[]) => readFileSync(fixturePath(...parts), 'utf8');

// 매니저별 샘플 프로젝트(projects/README.md). 폴더 → lock 파일 이름(fixture에는 끝에 .txt)
export const PROJECTS = {
	npm: 'package-lock.json',
	pnpm: 'pnpm-lock.yaml',
	'yarn-classic': 'yarn.lock',
	'yarn-berry': 'yarn.lock',
	bun: 'bun.lock',
} as const;

// package.json build 스크립트의 banner와 같다. 번들 안의 CommonJS 의존성(yaml)이 node 내장 모듈을 require할 수 있게 한다
export const BUNDLE_BANNER = "#!/usr/bin/env node\nimport { createRequire } from 'node:module'; const require = createRequire(import.meta.url);";
