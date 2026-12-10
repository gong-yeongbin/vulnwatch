import { cachePath, emptyCache, loadCache, saveCache } from '../cache';
import { isValidNpmName, type PackageRef } from '../name';
import { checkOrNotify, type HookContext } from './check';
import { denyOutput, findingKey, findingsOutput, unreported } from './output';

// PreToolUse(Bash 설치 명령): 확인된 악성이면 매번 차단, 존재하지 않음·의심은 처음 한 번 경고.
// 취약은 여기서 내지 않는다(설치 뒤 PostToolUse가 lock으로 알린다). 설치 전이라 캐시 (a)는 고치지 않는다
export async function preToolUse(dir: string, packages: PackageRef[], ctx: HookContext): Promise<void> {
	const findings = await checkOrNotify(packages, ctx);
	if (findings === null) return;

	const malicious = findings.filter((f) => f.verdict === 'malicious' && isValidNpmName(f.package));
	if (malicious.length > 0) {
		ctx.out(denyOutput(malicious));
		return;
	}
	const path = await cachePath(dir, ctx.env, ctx.home);
	const cache = (await loadCache(path)) ?? emptyCache();
	const warnings = unreported(
		findings.filter((f) => f.verdict === 'not_found' || f.verdict === 'suspicious'),
		cache.reported,
	);
	if (warnings.length === 0) return;
	for (const finding of warnings) cache.reported.add(findingKey(finding));
	await saveCache(path, cache);
	ctx.out(findingsOutput('pre-tool-use', warnings));
}
