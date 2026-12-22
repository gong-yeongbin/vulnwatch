-- Node.js 코어 취약점(nodejs/security-wg)과 메이저별 지원 종료일(nodejs/Release). 다른 테이블과 FK 없음
CREATE TABLE "node_core_vulnerabilities" (
    "id" TEXT NOT NULL,
    "cves" TEXT[],
    "vulnerable" TEXT NOT NULL,
    "patched" TEXT,
    "severity" TEXT NOT NULL,

    CONSTRAINT "node_core_vulnerabilities_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "node_release_schedule" (
    "major" TEXT NOT NULL,
    "end_date" DATE NOT NULL,

    CONSTRAINT "node_release_schedule_pkey" PRIMARY KEY ("major")
);
