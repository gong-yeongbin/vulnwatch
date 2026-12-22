import { Type } from 'class-transformer';
import { ArrayMaxSize, IsArray, IsIn, IsOptional, IsString, MaxLength, ValidateNested } from 'class-validator';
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

// 프로젝트가 지정한 Node.js 버전을 어디서 읽었는가(CLI가 .nvmrc → .node-version → volta.node → engines.node 순으로 하나를 읽는다)
export const PROJECT_SOURCES = ['.nvmrc', '.node-version', 'volta', 'engines'] as const;
export type ProjectSource = (typeof PROJECT_SOURCES)[number];

export class ProjectRuntimeDto {
	// 정확한 x.y.z면 취약점과 지원 종료, 메이저만(18)이면 지원 종료만 본다. 그 밖의 형식은 400이 아니라 결과에서 빠진다
	@IsString()
	@MaxLength(256)
	version: string;

	@IsIn(PROJECT_SOURCES)
	source: ProjectSource;
}

export class RuntimeDto {
	// 훅을 실행하는 Node.js 버전(process.versions.node). 정식 x.y.z가 아니면 400이 아니라 결과에서 빠진다
	@IsOptional()
	@IsString()
	@MaxLength(256)
	node?: string;

	@IsOptional()
	@ValidateNested()
	@Type(() => ProjectRuntimeDto)
	project?: ProjectRuntimeDto;
}

export class CheckRequestDto {
	@IsArray()
	@ArrayMaxSize(MAX_PACKAGES)
	@ValidateNested({ each: true })
	@Type(() => PackageDto)
	packages: PackageDto[];

	// Node.js 런타임 검사(선택). 없으면 패키지만 본다
	@IsOptional()
	@ValidateNested()
	@Type(() => RuntimeDto)
	runtime?: RuntimeDto;
}

export type CheckResponse = { results: Finding[] };
