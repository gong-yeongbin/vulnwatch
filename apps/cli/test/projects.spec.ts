import { existsSync } from 'node:fs';
import { fixturePath, PROJECTS, readFixture } from './fixtures';

describe('매니저별 샘플 프로젝트 (T128)', () => {
	it('다섯 샘플이 같은 package.json과 각자의 lock 파일을 갖는다', () => {
		const packageJson = readFixture('projects', 'npm', 'package.json.txt');
		for (const [dir, lock] of Object.entries(PROJECTS)) {
			expect(readFixture('projects', dir, 'package.json.txt')).toBe(packageJson);
			expect(existsSync(fixturePath('projects', dir, `${lock}.txt`))).toBe(true);
		}
	});
});
