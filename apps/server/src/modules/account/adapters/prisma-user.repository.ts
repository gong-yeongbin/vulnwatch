import { Injectable } from '@nestjs/common';
import { PrismaService } from '@/infra/prisma/prisma.service';
import type { GoogleProfile, User, UserRepository } from '../ports/user.repository';

const SELECT = { id: true, email: true } as const;

@Injectable()
export class PrismaUserRepository implements UserRepository {
	constructor(private readonly prisma: PrismaService) {}

	upsertGoogle({ sub, email, name }: GoogleProfile): Promise<User> {
		return this.prisma.users.upsert({
			where: { google_sub: sub },
			create: { google_sub: sub, email, name },
			update: { email, name },
			select: SELECT,
		});
	}

	findById(id: number): Promise<User | null> {
		return this.prisma.users.findUnique({ where: { id }, select: SELECT });
	}
}
