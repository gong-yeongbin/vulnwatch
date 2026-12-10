import { checkPackagesInput, MAX_PACKAGES, suggestFixInput, vulnerabilityIdInput } from './tool-input';

describe('checkPackagesInput (T109 (5))', () => {
	const many = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `p${i}` }));

	it('200개·이름 1000자·버전 256자까지는 그대로 통과한다. 이름 규칙은 여기서 보지 않는다', () => {
		expect(checkPackagesInput(many(MAX_PACKAGES))).toEqual({ ok: true, value: many(MAX_PACKAGES) });
		const edge = [{ name: 'a'.repeat(1000), version: '1'.repeat(256) }, { name: '../etc/passwd' }];
		expect(checkPackagesInput(edge)).toEqual({ ok: true, value: edge });
	});

	it('201개, 이름 1001자, 버전 257자는 오류 문구', () => {
		expect(checkPackagesInput(many(201))).toEqual({ ok: false, message: '패키지는 한 번에 200개까지 검사할 수 있습니다.' });
		expect(checkPackagesInput([{ name: 'a'.repeat(1001) }])).toEqual({ ok: false, message: '패키지 이름은 1000자 이하여야 합니다.' });
		expect(checkPackagesInput([{ name: 'a', version: '1'.repeat(257) }])).toEqual({ ok: false, message: '버전은 256자 이하여야 합니다.' });
	});
});

describe('vulnerabilityIdInput (T110 (8)(9))', () => {
	it('영문·숫자·-·_·.·: 1~200자만 받는다', () => {
		for (const id of ['GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337', 'a_b.c:d', 'A'.repeat(200)]) expect(vulnerabilityIdInput(id)).toEqual({ ok: true, value: id });
		for (const id of ['A'.repeat(201), '../etc/passwd', 'GHSA x', 'GHSA<x>', '']) {
			expect(vulnerabilityIdInput(id)).toEqual({ ok: false, message: '취약점 ID는 영문·숫자·-·_·.·: 1~200자여야 합니다.' });
		}
	});
});

describe('suggestFixInput (T171)', () => {
	it('이름 규칙에 맞고 정확한 버전만 받는다', () => {
		expect(suggestFixInput('lodash', '4.17.20')).toEqual({ ok: true, value: { name: 'lodash', version: '4.17.20' } });
		expect(suggestFixInput('@scope/pkg', '1.0.0-rc.1')).toEqual({ ok: true, value: { name: '@scope/pkg', version: '1.0.0-rc.1' } });
		for (const version of ['^4.17.0', 'latest', '', '4.x']) {
			expect(suggestFixInput('lodash', version)).toEqual({ ok: false, message: '정확한 버전(예: 1.2.3)을 입력해야 합니다. 범위·태그는 받지 않습니다.' });
		}
		for (const name of ['Lodash', '../etc/passwd', '']) expect(suggestFixInput(name, '1.0.0')).toEqual({ ok: false, message: 'npm 패키지 이름 규칙에 맞지 않습니다.' });
	});
});
