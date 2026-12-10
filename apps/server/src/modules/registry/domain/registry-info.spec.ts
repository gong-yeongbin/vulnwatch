import { parseRegistryDoc, parseWeeklyDownloads } from './registry-info';

describe('parseRegistryDoc', () => {
	it('버전 목록, latest, 생성일을 뽑는다', () => {
		expect(
			parseRegistryDoc({
				name: 'lodash',
				'dist-tags': { latest: '4.17.21', next: '5.0.0-beta' },
				versions: { '4.17.20': {}, '4.17.21': {} },
				time: { created: '2012-04-23T16:37:11.912Z', modified: '2024-01-01T00:00:00Z', '4.17.21': '2021-02-20T15:42:16.891Z' },
			}),
		).toEqual({ versions: ['4.17.20', '4.17.21'], latest: '4.17.21', createdAt: new Date('2012-04-23T16:37:11.912Z') });
	});

	it('값이 없으면 빈 목록·null, 생성일이 날짜가 아니면 null', () => {
		expect(parseRegistryDoc({})).toEqual({ versions: [], latest: null, createdAt: null });
		expect(parseRegistryDoc({ time: { created: 'not a date' } }).createdAt).toBeNull();
	});

	it('형식이 틀리면 예외', () => {
		expect(() => parseRegistryDoc({ versions: 'x' })).toThrow();
		expect(() => parseRegistryDoc(null)).toThrow();
	});
});

describe('parseWeeklyDownloads', () => {
	it('downloads 값을 준다. 형식이 틀리면 예외', () => {
		expect(parseWeeklyDownloads({ downloads: 123, package: 'lodash' })).toBe(123);
		expect(() => parseWeeklyDownloads({ error: 'x' })).toThrow();
		expect(() => parseWeeklyDownloads({ downloads: -1 })).toThrow();
	});
});
