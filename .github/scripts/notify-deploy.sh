#!/usr/bin/env bash
# 배포 알림을 munjigi 인그레스(/in/<slug>)로 보낸다. deploy.yml의 알림 단계가 부른다(munjigi 레포의 같은 스크립트를 옮겨 왔다).
# 입력 env: WEBHOOK_URL, WEBHOOK_SECRET(저장소 시크릿), STAGE(start|success|failure), SERVICE_URL(성공 때만 text에 넣는 링크, 선택),
#   COMMIT_SUBJECT(선택. 비면 git log의 첫 줄. 워크플로우에서는 넣지 않고 로컬 검증만 쓴다), 그리고 GitHub 기본 env(GITHUB_*).
#   deploy.yml은 release.yml이 부르는 재사용 워크플로라 GITHUB_WORKFLOW가 호출한 쪽 이름(release)이다
# 서명: X-Timestamp = 초 단위 유닉스 시각, X-Signature = hex(HMAC-SHA256(WEBHOOK_SECRET, "<timestamp>.<본문>")).
# munjigi 소스 설정과 짝이다(signed_payload {header:x-timestamp}.{body}, 허용 오차 300초).
# 로그에는 stage와 응답 상태 코드만 남긴다. URL·키·서명은 찍지 않는다
set -euo pipefail

# 시크릿이 하나라도 비면 보내지 않는다. 배포 결과에 영향을 주지 않게 성공으로 끝낸다
if [ -z "${WEBHOOK_URL:-}" ] || [ -z "${WEBHOOK_SECRET:-}" ]; then
	echo "notify: WEBHOOK_URL 또는 WEBHOOK_SECRET이 없어 ${STAGE:-?} 알림을 건너뜀"
	exit 0
fi

STAGE="${STAGE:?STAGE가 필요하다}"
SERVICE_URL="${SERVICE_URL:-}"
SUBJECT="${COMMIT_SUBJECT:-}"
if [ -z "$SUBJECT" ]; then
	SUBJECT="$(git log -1 --format=%s 2>/dev/null || true)"
fi

RUN_URL="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"
SHORT_SHA="${GITHUB_SHA:0:7}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BODY="$WORK/body.json"

# 커밋 메시지 같은 외부 문자열은 jq --arg로만 넣어 JSON 이스케이프를 맡긴다.
# text는 Slack용 줄 단위다: "<이모지> *<저장소 이름>* <워크플로> <결과>" / "<sha> <제목>" / "by <actor>" / 실행 로그 링크 / (성공이면) 서비스 링크.
# 제목은 첫 " — " 앞까지(없거나 앞이 비면 전체), 100글자를 넘으면 잘라 "…". 자른 뒤 Slack 특수문자(& < >)를 바꾼다
# run_id·run_attempt·stage가 본문에 있어 재실행·단계마다 본문이 달라진다(munjigi는 본문 해시로 중복을 거른다)
jq -cn \
	--arg stage "$STAGE" \
	--arg workflow "$GITHUB_WORKFLOW" \
	--arg run_id "$GITHUB_RUN_ID" \
	--argjson run_attempt "$GITHUB_RUN_ATTEMPT" \
	--arg repository "$GITHUB_REPOSITORY" \
	--arg sha "$GITHUB_SHA" \
	--arg short_sha "$SHORT_SHA" \
	--arg actor "$GITHUB_ACTOR" \
	--arg event "$GITHUB_EVENT_NAME" \
	--arg run_url "$RUN_URL" \
	--arg subject "$SUBJECT" \
	--arg service_url "$SERVICE_URL" \
	'
	def slack: gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;");
	def title: (split(" — ") as $p | if ($p | length) > 1 and $p[0] != "" then $p[0] else . end)
		| if length > 100 then .[0:100] + "…" else . end;
	({ start: "🚀", success: "✅", failure: "❌" }[$stage] // "") as $emoji
	| ({ start: "시작", success: "성공", failure: "실패" }[$stage] // $stage) as $result
	| ([$emoji, "*" + ($repository | split("/") | last | slack) + "*", ($workflow | slack), $result] | map(select(. != "")) | join(" ")) as $head
	| ([$head, $short_sha + " " + ($subject | title | slack), "by " + ($actor | slack), "<" + $run_url + "|실행 로그>"]
		+ (if $stage == "success" and $service_url != ""
			then ["<" + $service_url + "|" + ($service_url | sub("^https?://"; "") | sub("/.*$"; "")) + ">"]
			else [] end)) as $lines
	| {
		text: ($lines | join("\n")),
		workflow: $workflow,
		stage: $stage,
		run_id: $run_id,
		run_attempt: $run_attempt,
		repository: $repository,
		sha: $sha,
		actor: $actor,
		event: $event,
		run_url: $run_url
	}' >"$BODY"

# 시각은 여기 한 곳에서만 계산한다
TS=$(date +%s)
# 서명 대상은 본문 파일의 바이트 그대로다. 보낼 때도 같은 파일을 --data-binary로 보낸다.
# openssl 출력의 앞부분(LibreSSL·OpenSSL마다 다르다)은 버리고 마지막 필드의 hex만 쓴다
SIGNATURE=$({ printf '%s.' "$TS"; cat "$BODY"; } | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" | awk '{print $NF}')

STATUS=$(curl -sS -o "$WORK/response" -w '%{http_code}' --max-time 10 \
	-X POST \
	-H "Content-Type: application/json" \
	-H "X-Timestamp: $TS" \
	-H "X-Signature: $SIGNATURE" \
	--data-binary @"$BODY" \
	"$WEBHOOK_URL" 2>/dev/null || true)
# 연결 실패면 curl이 000을 적는다. curl 오류 메시지는 URL을 담을 수 있어 버린다
STATUS="${STATUS:-000}"

echo "notify: ${STAGE} 알림 응답 ${STATUS}"
case "$STATUS" in
	2??) exit 0 ;;
	*) exit 1 ;;
esac
