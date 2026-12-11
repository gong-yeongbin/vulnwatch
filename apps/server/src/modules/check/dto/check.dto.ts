import { Type } from 'class-transformer';
import { ArrayMaxSize, IsArray, IsOptional, IsString, MaxLength, ValidateNested } from 'class-validator';
import type { Finding } from '../domain/finding';

// 요청당 패키지 수 상한
export const MAX_PACKAGES = 200;

export class PackageDto {
	// npm 이름 규칙에 맞지 않는 이름은 400이 아니라 결과에서 빠진다. 길이만 여기서 막는다
	@IsString()
	@MaxLength(1000)
	name: string;

	// 정확한 버전이면 취약점까지 본다. 없거나 범위(^4.17.0)면 모든 버전을 덮는 악성 신고만 본다
	@IsOptional()
	@IsString()
	@MaxLength(256)
	version?: string;
}

export class CheckRequestDto {
	@IsArray()
	@ArrayMaxSize(MAX_PACKAGES)
	@ValidateNested({ each: true })
	@Type(() => PackageDto)
	packages: PackageDto[];
}

export type CheckResponse = { results: Finding[] };
