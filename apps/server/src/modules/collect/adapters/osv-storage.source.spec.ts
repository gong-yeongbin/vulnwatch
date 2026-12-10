import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { arrayBufferOf, osvFixture, readFixture } from '../../../../test/fixtures';
import { HttpsClient } from '@/infra/https/https.client';
import { OSV_BASE_URL, OsvStorageSource } from './osv-storage.source';

// 덤프 임시 폴더를 이 파일 전용 디렉터리에 만들게 한다(os.tmpdir()은 TMPDIR을 따른다). 다른 테스트 파일도 덤프를 받는다
const TMP = mkdtempSync(join(tmpdir(), 'vulnwatch-osv-spec-'));
const tempDirs = () => readdirSync(TMP).filter((name) => name.startsWith('vulnwatch-osv-'));

const MODIFIED = ['2026-12-03T00:00:00.000000001Z,MAL-2023-1', '2026-12-02T00:00:00Z,GHSA-p6mc-m468-83gw', '2026-12-01T00:00:00Z,GHSA-old'];

describe('OsvStorageSource', () => {
	let modified = MODIFIED.join('\n');
	const server = setupServer(
		http.get(`${OSV_BASE_URL}/all.zip`, () => HttpResponse.arrayBuffer(arrayBufferOf(readFixture('osv', 'all.zip')))),
		http.get(`${OSV_BASE_URL}/modified_id.csv`, () => HttpResponse.text(modified)),
		http.get(`${OSV_BASE_URL}/:file`, ({ params }) => {
			const id = String(params.file).replace(/\.json$/, '');
			return id === 'GHSA-gone' ? new HttpResponse(null, { status: 404 }) : HttpResponse.json(osvFixture(id) as object);
		}),
	);
	beforeAll(() => {
		vi.stubEnv('TMPDIR', TMP);
		server.listen({ onUnhandledRequest: 'error' });
	});
	afterEach(() => (modified = MODIFIED.join('\n')));
	afterAll(() => {
		server.close();
		vi.unstubAllEnvs();
		rmSync(TMP, { recursive: true, force: true });
	});

	const source = new OsvStorageSource(new HttpsClient());

	it('덤프 zip을 받아 레코드를 몇 번이든 처음부터 읽고, dispose하면 임시 파일을 지운다', async () => {
		const dump = await source.downloadDump();
		const ids = async () => {
			const result: unknown[] = [];
			for await (const record of dump.records()) result.push((record as { id: string }).id);
			return result.sort();
		};

		const expected = ['GHSA-p6mc-m468-83gw', 'GHSA-test-badn-ame0', 'GHSA-test-miss-ing0', 'MAL-2023-1'];
		expect(await ids()).toEqual(expected);
		expect(await ids()).toEqual(expected);

		const dirs = tempDirs();
		expect(dirs).toHaveLength(1);
		await dump.dispose();
		expect(existsSync(join(TMP, dirs[0]!))).toBe(false);
	});

	it('since 이후(같은 시각 포함) 줄만 읽고 그보다 오래된 줄에서 멈춘다', async () => {
		const entries = await source.modifiedSince(new Date('2026-12-02T00:00:00Z'));
		expect(entries.map((e) => e.id)).toEqual(['MAL-2023-1', 'GHSA-p6mc-m468-83gw']);
	});

	it('형식이 틀린 줄을 만나면 예외', async () => {
		modified = ['2026-12-03T00:00:00Z,MAL-2023-1', '', 'broken line'].join('\n');
		await expect(source.modifiedSince(new Date('2026-01-01T00:00:00Z'))).rejects.toThrow('OSV 수정 목록 형식이 틀렸다');
	});

	it('레코드 하나를 id로 받고, 없으면(404) null', async () => {
		expect(await source.fetchRecord('GHSA-gone')).toBeNull();
		expect(await source.fetchRecord('MAL-2023-1')).toEqual(osvFixture('MAL-2023-1'));
	});

	it('덤프를 받다 실패하면 임시 폴더를 지우고 예외', async () => {
		server.use(http.get(`${OSV_BASE_URL}/all.zip`, () => new HttpResponse(null, { status: 500 })));
		await expect(source.downloadDump()).rejects.toThrow('다운로드 실패(500)');
		expect(tempDirs()).toEqual([]);
	});
});
