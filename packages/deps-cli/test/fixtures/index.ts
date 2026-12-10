import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const fixturePath = (...parts: string[]) => join(__dirname, ...parts);
export const readFixture = (...parts: string[]) => readFileSync(fixturePath(...parts), 'utf8');
