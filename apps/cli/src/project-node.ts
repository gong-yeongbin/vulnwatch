import { join } from 'node:path';
import { readLimited, safeJsonParse } from './io/safe-read';

// 프로젝트가 지정한 Node.js 버전과 그 출처. version은 정확한 x.y.z(취약점·지원 종료) 또는 메이저만(지원 종료만)
export const PROJECT_SOURCES = ['.nvmrc', '.node-version', 'volta', 'engines'] as const;
export type ProjectSource = (typeof PROJECT_SOURCES)[number];
export type ProjectNode = { version: string; source: ProjectSource };

// 버전 파일·volta.node: 22.11.0·v22.11.0 → 정확한 버전, 18·v18·18.x → 메이저
const EXACT = /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/;
const MAJOR = /^v?(0|[1-9]\d*)(?:\.x)?$/;
// engines.node는 단순한 하한만: >=20·^20·20.x → 메이저 20
const ENGINES_MAJOR = /^(?:>=|\^)?(0|[1-9]\d*)(?:\.x)?$/;

// 판정할 수 없는 값이면 null
function versionOf(value: string): string | null {
	const text = value.trim();
	return EXACT.exec(text)?.[1] ?? MAJOR.exec(text)?.[1] ?? null;
}

function enginesMajor(value: string): string | null {
	const text = value.trim();
	return /^\d+$/.test(text) ? null : (ENGINES_MAJOR.exec(text)?.[1] ?? null);
}

// 값이 있으면 그 값(판정할 수 없으면 null로 끝), 출처가 없으면 undefined(다음 출처로)
type Found = ProjectNode | null | undefined;

const fromValue = (value: unknown, source: ProjectSource, parse: (text: string) => string | null): Found => {
	if (value === undefined) return undefined;
	const version = typeof value === 'string' ? parse(value) : null;
	return version === null ? null : { version, source };
};

// 폴더(프로젝트 루트)에서만 .nvmrc → .node-version → package.json volta.node → engines.node 순으로 처음 있는 출처 하나를 읽는다.
// 그 출처의 값을 판정할 수 없으면 다음 출처로 넘어가지 않고 null(실제로 쓰는 파일을 따른다). 파일이 없거나 읽지 못하면 출처 없음
export async function readProjectNode(dir: string): Promise<ProjectNode | null> {
	for (const file of ['.nvmrc', '.node-version'] as const) {
		const text = await readLimited(join(dir, file), MAX_VERSION_FILE_BYTES);
		if (text !== null) return fromValue(text, file, versionOf) ?? null;
	}
	const text = await readLimited(join(dir, 'package.json'));
	const json = text === null ? undefined : safeJsonParse(text);
	const record = (value: unknown) => (typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {});
	const pkg = record(json);
	const volta = fromValue(record(pkg.volta).node, 'volta', versionOf);
	return volta !== undefined ? volta : (fromValue(record(pkg.engines).node, 'engines', enginesMajor) ?? null);
}

// .nvmrc·.node-version은 한 줄이다. 이보다 크면 읽지 않는다(출처 없음)
const MAX_VERSION_FILE_BYTES = 1024;
