import { Module } from '@nestjs/common';
import { NpmRegistry } from './adapters/npm-registry';
import { PACKAGE_REGISTRY } from './ports/package-registry';

@Module({
	providers: [{ provide: PACKAGE_REGISTRY, useClass: NpmRegistry }],
	exports: [PACKAGE_REGISTRY],
})
export class RegistryModule {}
