import { isValidNpmName, type PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import { denyOutput } from './output';

// PreToolUse(Bash 설치 명령): 확인된 악성이면 매번 차단한다. 그 밖의 결과는 내지 않는다(취약은 설치 뒤 PostToolUse가 lock으로 알린다).
// 설치 전이라 캐시는 고치지 않는다
export async function preToolUse(packages: PackageRef[], ctx: HookContext): Promise<void> {
	const findings = await checkOrNotify(packages, ctx);
	if (findings === null) return;
	const malicious = findings.filter((f) => f.verdict === 'malicious' && isValidNpmName(f.package));
	if (malicious.length > 0) ctx.out(denyOutput(malicious));
}
