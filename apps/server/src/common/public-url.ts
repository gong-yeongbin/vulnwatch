import type { ConfigService } from '@nestjs/config';

// vulnwatch 서버의 공개 주소(origin). OAuth issuer, 액세스 토큰 aud, 메타데이터·콜백 주소의 기준이다
export function publicUrlOf(config: ConfigService): string {
	return new URL(config.getOrThrow<string>('VULNWATCH_PUBLIC_URL')).origin;
}
