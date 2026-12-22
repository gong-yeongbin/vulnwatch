import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readProjectNode } from './project-node';

describe('readProjectNode (T28)', () => {
	let dir: string;
	beforeEach(async () => {
		dir = await mkdtemp(join(tmpdir(), 'vulnwatch-node-'));
	});
	afterEach(() => rm(dir, { recursive: true, force: true }));

	const write = (files: Record<string, string | object>) =>
		Promise.all(Object.entries(files).map(([name, value]) => writeFile(join(dir, name), typeof value === 'string' ? value : JSON.stringify(value))));
	const read = async (files: Record<string, string | object>) => {
		await rm(dir, { recursive: true, force: true });
		await mkdir(dir);
		await write(files);
		return readProjectNode(dir);
	};

	it('(a)(b) .nvmrc 정확한 버전, v 접두사는 뗀다', async () => {
		expect(await read({ '.nvmrc': '22.11.0\n' })).toEqual({ version: '22.11.0', source: '.nvmrc' });
		expect(await read({ '.nvmrc': 'v22.11.0' })).toEqual({ version: '22.11.0', source: '.nvmrc' });
	});

	it('(c)(d) 메이저만·v18·18.x·앞뒤 공백', async () => {
		for (const text of ['18', 'v18', '18.x']) expect(await read({ '.nvmrc': text })).toEqual({ version: '18', source: '.nvmrc' });
		expect(await read({ '.nvmrc': '  20  \n' })).toEqual({ version: '20', source: '.nvmrc' });
	});

	it('(e) .nvmrc를 판정할 수 없으면 .node-version으로 넘어가지 않고 null', async () => {
		for (const text of ['lts/*', 'node', '>=18 <20']) expect(await read({ '.nvmrc': text, '.node-version': '22.11.0' })).toBeNull();
	});

	it('(f) .node-version', async () => {
		expect(await read({ '.node-version': '20.1.0' })).toEqual({ version: '20.1.0', source: '.node-version' });
	});

	it('(g) volta.node가 engines보다 먼저', async () => {
		expect(await read({ 'package.json': { volta: { node: '22.11.0' }, engines: { node: '>=18' } } })).toEqual({ version: '22.11.0', source: 'volta' });
	});

	it('(h) engines의 단순 하한은 메이저', async () => {
		for (const node of ['>=20', '^20', '20.x']) expect(await read({ 'package.json': { engines: { node } } })).toEqual({ version: '20', source: 'engines' });
	});

	it('(i)(j)(k)(l) 복합 범위·출처 없음·volta 판정 불가·깨진 package.json은 null', async () => {
		for (const node of ['>=18 <21', '^20 || ^22', '20', 18]) expect(await read({ 'package.json': { engines: { node } } })).toBeNull();
		expect(await read({})).toBeNull();
		expect(await read({ 'package.json': { name: 'x' } })).toBeNull();
		expect(await read({ 'package.json': { volta: { node: 'lts' }, engines: { node: '>=20' } } })).toBeNull();
		expect(await read({ 'package.json': '{' })).toBeNull();
	});

	it('(m) .nvmrc가 package.json보다 먼저', async () => {
		expect(await read({ '.nvmrc': '18', 'package.json': { volta: { node: '22.11.0' } } })).toEqual({ version: '18', source: '.nvmrc' });
	});

	it('(n) .nvmrc가 폴더면(읽기 null) 다음 출처로', async () => {
		await rm(dir, { recursive: true, force: true });
		await mkdir(join(dir, '.nvmrc'), { recursive: true });
		await writeFile(join(dir, '.node-version'), '20.1.0');
		expect(await readProjectNode(dir)).toEqual({ version: '20.1.0', source: '.node-version' });
	});

	it('(o) 하위 폴더의 .nvmrc는 보지 않는다', async () => {
		await mkdir(join(dir, 'sub'));
		await writeFile(join(dir, 'sub', '.nvmrc'), '18');
		expect(await readProjectNode(dir)).toBeNull();
	});
});
