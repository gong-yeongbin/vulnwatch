# vulnwatch

[한국어](README.ko.md) | **English**

A Claude Code plugin that warns you about malicious and vulnerable packages in your JS projects.

## Requirements

- Claude Code
- Node 24 or later
- A Google account (for login)

## Installation

Run these inside Claude Code:

```
/plugin marketplace add gong-yeongbin/gong-yeongbin-skills
/plugin install vulnwatch@gong-yeongbin-skills
```

Once installed, open a new session. There is no separate CLI to install (it ships with the plugin).

## Login

After installation, your first prompt is blocked and the following notice appears:

```
🔐 vulnwatch needs authentication...
```

1. Click the notice text to open your browser and log in with Google.
   If your terminal does not support clickable links, enter `/vulnwatch:login` (it shows the URL and opens it in your browser).
2. Click **Approve**. Only approve if you opened the link yourself from Claude Code.
3. Go back to Claude Code and send your prompt again. You are done when you see "vulnwatch에 연결했습니다" (connected to vulnwatch).

- You log in once per machine. If you don't use it for 30 days, you will be asked again.
- The link is valid for 5 minutes. After that, get a new one with `/vulnwatch:login`.

## Usage

There is nothing to do. Just use Claude Code as usual.

- When a session opens, it scans every package in the project's lock file, together with the Node.js version running Claude Code and the Node.js version the project specifies.
- Vulnerability data is updated every day. On your first prompt after 06:00 KST (21:00 UTC), it scans everything again, even if the session stayed open.
- When `package.json` or a lock file changes, it scans the newly added packages. This works the same whether Claude installed them, or you installed them yourself with a `!` command or in another terminal.
- When `.nvmrc` or `.node-version` changes, or the Node.js version in `package.json` (`volta.node`, `engines.node`) changes, it scans only Node.js again.
- If there is a problem, a warning appears when you enter a prompt.

```
⚠️  vulnwatch: 1 malicious, 5 vulnerable (❗ 1 known exploited)
  🚨 [Malicious] flatmap-stream@0.0.1-security
      MAL-2025-20690 — remove this package
  ❗ [Vulnerable] jquery@3.4.1
      GHSA-jpcq-cgw6-v4j6, MODERATE — fixed in 3.5.0
      GHSA-257q-pv89-v3xv, MODERATE — fixed in 3.5.0
      GHSA-gxr4-xjj5-5px2, MODERATE — fixed in 3.5.0
  🔸 [Vulnerable] lodash@4.17.20 · via express
      GHSA-35jh-r3h4-6jhm, HIGH — fixed in 4.17.21
  🔸 [Node.js] node@18.20.0 (runtime)
      CVE-2024-27983, HIGH — fixed in 18.20.1
      node@18.20.0 — end-of-life, upgrade to a supported major
```

- **[Malicious]** (red): a malicious package. Remove it right away and check your system. Installation is not blocked, so its install scripts may already have run.
- **[Vulnerable]** (yellow): a version with known vulnerabilities. Under the header line for each package@version, each vulnerability is listed on its own line (known exploited first, then by severity). Upgrade to the version after `fixed in` or later. If a package has several vulnerabilities, you need the highest `fixed in` version among them.
- **❗ known exploited**: a vulnerability confirmed to have been used in real attacks ([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)). Only that result line is red. A package with such a vulnerability gets `❗` instead of `🔸` in its header and is listed right after malicious packages, before other vulnerable ones. Fix these first. Not being in KEV does not mean a vulnerability is not being exploited.
- **[Node.js]** (yellow): a Node.js version with known vulnerabilities (`runtime-vulnerable`) or past its end-of-life (`runtime-eol`). The parentheses show where the version came from: `runtime` is the Node.js running Claude Code, and `.nvmrc`, `.node-version`, `volta` or `engines` is the version the project specifies. Known exploited Node.js vulnerabilities are counted and ordered like other known exploited ones. End-of-life lines come last and are not counted in the first line.
- `via`: for packages you did not install directly (indirect dependencies), it shows the name of the direct dependency that pulls them in (up to two, the rest as `+N`). Upgrading that direct dependency often fixes it. It is not shown for direct dependencies.
- Malicious warnings and known exploited vulnerable warnings appear on every prompt until you remove the package or upgrade to a fixed version. Other vulnerable warnings, including Node.js ones, appear only once (change this with `VULNWATCH_WARN_*`; known exploited vulnerabilities appear on every prompt regardless of the setting). Node.js end-of-life warnings appear only once regardless of the setting.

Supported lock files: `package-lock.json`, `pnpm-lock.yaml`.
Only files in the folder where you opened Claude Code are checked. For an app inside a monorepo, open Claude Code in that app's folder.

## Settings

Malicious warnings appear on every prompt, and vulnerable warnings appear only once (known exploited vulnerabilities appear on every prompt regardless of the setting). To change this, add the values to `env` in your Claude Code settings (`~/.claude/settings.json` or the project's `.claude/settings.json`).

```json
{ "env": { "VULNWATCH_WARN_MALICIOUS": "once", "VULNWATCH_WARN_VULNERABLE": "always" } }
```

| Environment variable | Values | Default |
|---|---|---|
| `VULNWATCH_WARN_MALICIOUS` | `always`: on every prompt, `once`: only once | `always` |
| `VULNWATCH_WARN_VULNERABLE` | `always`: on every prompt, `once`: only once (applies only to vulnerabilities that are not known exploited) | `once` |

Even with `once`, you are warned again if you remove a package and install it again. Any other value falls back to the default. Open a new session after changing the settings.

## Commands

| Command | What it does |
|---|---|
| `/vulnwatch:scan` | Scans the lock file in the current folder right away and shows all results |
| `/vulnwatch:fix [package...]` | Claude upgrades the vulnerable packages (all of them, or only the ones you name) within the same major version, then rescans, builds and tests. It never commits |
| `/vulnwatch:status` | Shows the logged-in account, the token expiry time and where the token is stored, plus the login link if one is waiting for approval |
| `/vulnwatch:login` | Checks that your login still works. If it doesn't, gets a login link and opens it in your browser |

`/vulnwatch:fix` is a skill that Claude carries out. The plugin's hook handles the other commands without Claude.

## What is sent

**Package names and versions**, the **Node.js version running Claude Code**, and the **Node.js version the project specifies** (with the file it came from) are sent to the server. The project version is read from the first of `.nvmrc` → `.node-version` → `package.json` `volta.node` → `engines.node` that exists in the project folder; if that value cannot be read as a version, no project version is sent. Source code, file paths and project names are not sent.
If the server does not respond or you are not logged in, the scan is skipped and your work continues as usual.

## Data sources

vulnwatch uses npm data from [OSV](https://osv.dev), the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog ([feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)), and Node.js data from the [Node.js Security Working Group](https://github.com/nodejs/security-wg) (core vulnerabilities) and [nodejs/Release](https://github.com/nodejs/Release) (end-of-life dates). A vulnerability is marked known exploited if its ID or an alias (CVE) is in KEV.

| ID | Source | License |
|---|---|---|
| `GHSA-…` | [GitHub Advisory Database](https://github.com/github/advisory-database) | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `MAL-…` | [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) | [Apache-2.0](https://github.com/ossf/malicious-packages/blob/main/LICENSE) |
| known exploited | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| Node.js `CVE-…`·`NSWG-COR-…` | [nodejs/security-wg](https://github.com/nodejs/security-wg) (`vuln/core`) | [MIT](https://github.com/nodejs/security-wg/blob/main/LICENSE.md) |
| Node.js end-of-life | [nodejs/Release](https://github.com/nodejs/Release) (`schedule.json`) | No license file (factual release dates) |

## License

[MIT](LICENSE)
