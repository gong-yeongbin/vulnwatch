# 빌드 컨텍스트는 모노레포 루트다(pnpm 워크스페이스 lockfile이 루트에 있다).
#   docker build -f apps/server/Dockerfile -t vulnwatch-server:<tag> .
#   docker build -f apps/server/Dockerfile --target migrate -t vulnwatch-migrate:<tag> .
#
# Fargate 태스크가 ARM64(Graviton)라 이미지도 arm64여야 한다 — x86 이미지를 push하면
# 태스크가 exec format error로 죽는다. Apple Silicon에서 빌드하면 기본이 arm64다.
FROM --platform=linux/arm64 node:24-slim AS base
ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
RUN corepack enable && corepack prepare pnpm@10.13.1 --activate

FROM base AS build
WORKDIR /repo

# 매니페스트만 먼저 복사해 install 레이어를 캐시한다 — 소스만 바뀌면 install을 건너뛴다.
# frozen-lockfile이 워크스페이스 전체를 대조하므로 쓰지 않는 워크스페이스의 package.json도 필요하다.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/server/package.json apps/server/
COPY apps/cli/package.json apps/cli/
COPY apps/plugin/package.json apps/plugin/
COPY packages/eslint-config/package.json packages/eslint-config/
COPY packages/typescript-config/package.json packages/typescript-config/
RUN pnpm install --frozen-lockfile --filter vulnwatch-server...

COPY apps/server apps/server
COPY packages packages

# 생성 클라이언트(src/generated)는 git에 없다. 없으면 @prisma/client 타입이 비어 build가 실패한다.
RUN pnpm --filter vulnwatch-server run generate
RUN pnpm --filter vulnwatch-server run build

# 런타임 의존성만 담긴 자립형 트리를 만든다 — dev 의존성이 빠지고 pnpm 심볼릭 링크도 풀린다.
# pnpm 10부터 deploy는 inject-workspace-packages=true를 요구한다. 그 옵션은 워크스페이스 패키지를
# 심볼릭 링크 대신 복사로 바꿔 로컬 DX를 해친다. server의 워크스페이스 의존성은 devDependencies뿐이라
# --prod에서 어차피 빠지므로 --legacy를 쓴다.
# 생성 클라이언트는 build가 dist/generated로 컴파일해 두므로 /app에서 다시 만들지 않는다(엔진 바이너리 없는 드라이버 어댑터 방식).
RUN pnpm --filter vulnwatch-server deploy --prod --legacy /app

# 마이그레이션 전용 이미지. 런타임 이미지엔 prisma CLI가 없어 build 단계(devDependencies 포함)를 그대로 쓴다.
# 배포 워크플로가 서비스를 갱신하기 전에 이 이미지(:migrate 태그)를 ECS run-task로 한 번 돌린다.
# prisma.config.ts는 .env가 없으면(.dockerignore) 조용히 넘어가고 DATABASE_URL을 환경 변수에서 읽는다.
FROM build AS migrate
WORKDIR /repo/apps/server
CMD ["pnpm", "run", "deploy"]

FROM base AS runner
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build --chown=node:node /app ./
USER node

# 실제 값은 ECS가 PORT로 주입한다.
EXPOSE 3001

# API와 04:00 OSV 수집 스케줄러가 같은 프로세스다. OSV 전체 적재는 같은 이미지에서 명령만 바꿔 일회성으로 돌린다:
#   node dist/main.import-osv
CMD ["node", "dist/main"]
