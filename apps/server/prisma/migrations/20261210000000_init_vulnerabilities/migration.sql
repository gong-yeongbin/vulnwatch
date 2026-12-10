-- CreateTable
CREATE TABLE "vulnerabilities" (
    "id" TEXT NOT NULL,
    "summary" TEXT,
    "details" TEXT,
    "severity" TEXT,
    "malicious" BOOLEAN NOT NULL DEFAULT false,
    "published" TIMESTAMP(3),
    "modified" TIMESTAMP(3) NOT NULL,
    "withdrawn" TIMESTAMP(3),

    CONSTRAINT "vulnerabilities_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "affected_ranges" (
    "id" SERIAL NOT NULL,
    "vulnerability_id" TEXT NOT NULL,
    "package" TEXT NOT NULL,
    "introduced" TEXT,
    "fixed" TEXT,
    "last_affected" TEXT,
    "versions" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "affected_ranges_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "aliases" (
    "vulnerability_id" TEXT NOT NULL,
    "alias" TEXT NOT NULL,

    CONSTRAINT "aliases_pkey" PRIMARY KEY ("vulnerability_id","alias")
);

-- CreateTable
CREATE TABLE "epss" (
    "cve" TEXT NOT NULL,
    "score" DOUBLE PRECISION NOT NULL,
    "percentile" DOUBLE PRECISION NOT NULL,
    "score_date" DATE NOT NULL,

    CONSTRAINT "epss_pkey" PRIMARY KEY ("cve")
);

-- CreateTable
CREATE TABLE "collect_state" (
    "name" TEXT NOT NULL,
    "value" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "collect_state_pkey" PRIMARY KEY ("name")
);

-- CreateIndex
CREATE INDEX "affected_ranges_package_idx" ON "affected_ranges"("package");

-- CreateIndex
CREATE INDEX "affected_ranges_vulnerability_id_idx" ON "affected_ranges"("vulnerability_id");

-- CreateIndex
CREATE INDEX "aliases_alias_idx" ON "aliases"("alias");

-- AddForeignKey
ALTER TABLE "affected_ranges" ADD CONSTRAINT "affected_ranges_vulnerability_id_fkey" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerabilities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "aliases" ADD CONSTRAINT "aliases_vulnerability_id_fkey" FOREIGN KEY ("vulnerability_id") REFERENCES "vulnerabilities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

