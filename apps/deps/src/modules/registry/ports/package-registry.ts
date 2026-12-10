import type { RegistryInfo } from '../domain/registry-info';

export const PACKAGE_REGISTRY = Symbol('PACKAGE_REGISTRY');

export interface PackageRegistry {
	// 예외를 던지지 않는다. 조회하지 못하면 unknown이다
	lookup(name: string): Promise<RegistryInfo>;
}
