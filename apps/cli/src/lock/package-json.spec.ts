import { parsePackageJson } from './package-json';

describe('package.json 의존성 (T103 (7))', () => {
	it('네 필드의 레지스트리 범위만 뽑고, 별칭은 실제 이름으로 바꾼다', () => {
		const text = JSON.stringify({
			name: 'app',
			dependencies: {
				a: '^1.0.0',
				b: '^2.1.0',
				w: 'workspace:*',
				f: 'file:../f',
				g: 'github:o/r',
				gs: 'o/r',
				gp: 'git+https://x.example/r.git',
				u: 'https://x.example/u.tgz',
				l: './local',
				k: 'link:../k',
				al: 'npm:real-pkg@^1.0.0',
				as: 'npm:@scope/real@2',
				an: 'npm:bare-alias',
				_bad_name: '1.0.0',
				num: 3,
			},
			optionalDependencies: { o: '^1.0.0' },
			peerDependencies: { p: '^2.0.0' },
			devDependencies: { a: '^1.0.0', d: '' },
			bundleDependencies: ['bd'],
		});

		expect(parsePackageJson(text)).toEqual({
			ok: true,
			packages: [
				{ name: 'a', version: '^1.0.0' },
				{ name: 'b', version: '^2.1.0' },
				{ name: 'real-pkg', version: '^1.0.0' },
				{ name: '@scope/real', version: '2' },
				{ name: 'bare-alias' },
				{ name: 'd' },
				{ name: 'o', version: '^1.0.0' },
				{ name: 'p', version: '^2.0.0' },
			],
		});
	});

	it.each(['{', '[]', 'null', '"x"'])('깨졌으면 ok false: %s', (text) => {
		expect(parsePackageJson(text)).toEqual({ ok: false });
	});

	it('의존성 필드가 없거나 객체가 아니면 빈 목록, 위험 키는 버린다', () => {
		expect(parsePackageJson('{"dependencies": [], "__proto__": {"dependencies": {"x": "1"}}}')).toEqual({ ok: true, packages: [] });
	});
});
