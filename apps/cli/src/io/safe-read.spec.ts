import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MAX_LOCK_BYTES, readLimited, safeJsonParse } from './safe-read';

describe('readLimited', () => {
	let dir: string;
	beforeAll(async () => {
		dir = await mkdtemp(join(tmpdir(), 'vulnwatch-cli-read-'));
	});
	afterAll(() => rm(dir, { recursive: true, force: true }));

	it('상한보다 작거나 같으면 읽고, 크면 읽지 않고 null (T49)', async () => {
		await writeFile(join(dir, 'small'), 'abc');
		await writeFile(join(dir, 'exact'), 'abcd');
		await writeFile(join(dir, 'big'), 'abcde');

		expect(await readLimited(join(dir, 'small'), 4)).toBe('abc');
		expect(await readLimited(join(dir, 'exact'), 4)).toBe('abcd');
		expect(await readLimited(join(dir, 'big'), 4)).toBeNull();
	});

	it('없는 파일·폴더는 예외 없이 null. 기본 상한은 50MB', async () => {
		expect(await readLimited(join(dir, 'missing'))).toBeNull();
		expect(await readLimited(dir)).toBeNull();
		expect(MAX_LOCK_BYTES).toBe(50 * 1024 * 1024);
	});
});

describe('safeJsonParse', () => {
	it('__proto__·constructor·prototype 키를 버리고 Object.prototype을 오염시키지 않는다 (T50)', () => {
		const parsed = safeJsonParse('{"__proto__": {"polluted": 1}, "constructor": {"prototype": {"polluted": 1}}, "a": 1, "nested": {"__proto__": {"polluted": 1}, "prototype": 2, "b": 2}}');

		expect(parsed).toEqual({ a: 1, nested: { b: 2 } });
		expect(Object.keys(parsed as object)).toEqual(['a', 'nested']);
		expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
	});

	it('깨진 JSON은 undefined', () => {
		expect(safeJsonParse('{')).toBeUndefined();
		expect(safeJsonParse('')).toBeUndefined();
	});
});
