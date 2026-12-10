// Device Flow 사용자 코드. RFC 8628 6.1이 권하는 모음 없는 자음 20자(0·O, 1·I 같은 혼동 문자와 단어가 만들어지는 것을 피한다).
// 8자리면 20^8 ≈ 256억 가지다
export const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';
export const USER_CODE_LENGTH = 8;

// randomInt는 [0, max) 정수(node:crypto randomInt). 사람이 읽기 쉽게 XXXX-XXXX로 낸다
export function generateUserCode(randomInt: (max: number) => number): string {
	let code = '';
	for (let i = 0; i < USER_CODE_LENGTH; i++) code += USER_CODE_ALPHABET[randomInt(USER_CODE_ALPHABET.length)];
	return `${code.slice(0, 4)}-${code.slice(4)}`;
}

// 사용자가 입력한 값을 저장 형식(대문자 8자, 구분자 없음)으로 바꾼다. 알파벳 밖 문자가 있으면 null
export function normalizeUserCode(input: string): string | null {
	const code = input.toUpperCase().replace(/[\s-]/g, '');
	if (code.length !== USER_CODE_LENGTH) return null;
	for (const char of code) if (!USER_CODE_ALPHABET.includes(char)) return null;
	return code;
}
