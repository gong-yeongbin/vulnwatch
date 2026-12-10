import { configOf } from '../../../test/fakes';
import { CipherService } from './cipher.service';

const KEY = Buffer.alloc(32, 7).toString('base64');

describe('CipherService', () => {
	it('암호화한 값을 되돌리고, 같은 값도 매번 다르게 암호화한다', () => {
		const cipher = new CipherService(configOf({ VULNWATCH_KEY_ENCRYPTION_KEY: KEY }));
		const encrypted = cipher.encrypt('{"d":"secret"}');
		expect(encrypted).not.toContain('secret');
		expect(cipher.encrypt('{"d":"secret"}')).not.toBe(encrypted);
		expect(cipher.decrypt(encrypted)).toBe('{"d":"secret"}');
	});

	it('다른 키나 변조된 값은 던진다', () => {
		const encrypted = new CipherService(configOf({ VULNWATCH_KEY_ENCRYPTION_KEY: KEY })).encrypt('x');
		expect(() => new CipherService(configOf({ VULNWATCH_KEY_ENCRYPTION_KEY: Buffer.alloc(32, 8).toString('base64') })).decrypt(encrypted)).toThrow();
		const raw = Buffer.from(encrypted, 'base64');
		raw[raw.length - 1]! ^= 1;
		expect(() => new CipherService(configOf({ VULNWATCH_KEY_ENCRYPTION_KEY: KEY })).decrypt(raw.toString('base64'))).toThrow();
	});

	it('32바이트가 아닌 키면 기동 단계에서 실패한다', () => {
		expect(() => new CipherService(configOf({ VULNWATCH_KEY_ENCRYPTION_KEY: Buffer.alloc(16).toString('base64') }))).toThrow('32바이트');
	});
});
