# vciy-go

[![Go Reference](https://pkg.go.dev/badge/github.com/VoxellInc/vciy-go.svg)](https://pkg.go.dev/github.com/VoxellInc/vciy-go)
[![OpenVEX Verified](https://app.vciy.com/badge/openvex.svg)](https://vciy.com/verify)
[![Live CISA KEV](https://app.vciy.com/badge/kev.svg)](https://vciy.com/kev)
[![MCP Server](https://img.shields.io/badge/MCP-app.vciy.com-0d6b4a)](https://vciy.com/mcp)

Zero-dependency Go client and OpenVEX v0.2.0 / CISA KEV verification SDK for [**vciy**](https://vciy.com) ([Streamable HTTP MCP](https://vciy.com/mcp) | [Live CISA KEV](https://vciy.com/kev) | [OpenVEX Gate](https://vciy.com/vex) | [Vulnerability Decision Records](https://vciy.com/vdr) | [Client-Side Verifier](https://vciy.com/verify)).

`vciy-go` queries VCIY's keyless-capable Streamable HTTP MCP endpoint (`https://app.vciy.com/api/v1/mcp`) out of the box and upgrades seamlessly to authenticated REST v1 endpoints (`/api/v1/cve/{id}`, `/api/v1/cve/{id}/check`, `/api/v1/vex`) when `VCIY_API_KEY` is set.

## Core Safety Guarantees

- **Unknown beats a false clear:** `VersionCheckResult.IsClear()` returns `true` only on an explicit deterministic `not-affected` verdict. Ambiguous or custom build strings return `unknown` and map to `under_investigation` in OpenVEX v0.2.0.
- **Null NVD scores never coalesce to `0.0`:** `VerifyKEV` and `RoutePrecedence` place CISA KEV vulnerabilities at `P0_IMMEDIATE`, evaluate CNA CVSS v3.1/v4.0 alongside NIST NVD, and route unenriched CVEs to `UNSCORED_TRIAGE` instead of `0.0`.
- **SHA-256 OpenVEX & CISA KEV conflict auditing:** `FetchOpenVEX` and `AuditVEX` check OpenVEX v0.2.0, CycloneDX VEX, and OASIS CSAF 2.0 statements against live CISA KEV exploitation records and emit a canonical SHA-256 receipt verifiable offline at [https://vciy.com/verify](https://vciy.com/verify).

## Install

```bash
go get github.com/VoxellInc/vciy-go@v0.3.0
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/VoxellInc/vciy-go"
)

func main() {
	ctx := context.Background()

	// 1. Multi-authority CVE lookup (works keyless via Streamable HTTP MCP or with VCIY_API_KEY)
	rec, err := vciy.LookupCVE(ctx, "CVE-2021-44228")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s KEV=%v fixed=%s receipt=%s\n", rec.CVE, rec.KEV.Listed, rec.Fixed, rec.URL)

	// 2. Deterministic product version range check
	chk, err := vciy.CheckVersion(ctx, "CVE-2021-44228", "2.14.1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verdict=%s affected=%v clear=%v fixed_in=%s\n",
		chk.Verdict, chk.IsAffected(), chk.IsClear(), chk.FixedIn)

	// 3. CISA KEV preemption and four-rung authority routing
	kev, err := vciy.VerifyKEV(ctx, "CVE-2021-44228")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("route=%s due=%s (%s)\n", kev.Route, kev.DueDate, kev.Reason)

	// 4. Deterministic OpenVEX v0.2.0 generation + live KEV conflict audit
	bundle, err := vciy.FetchOpenVEX(
		ctx,
		"CVE-2021-44228",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
		"2.17.1",
		"Platform Security Team",
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("OpenVEX status=%s sha256=%s kev_conflicts=%d\n",
		bundle.Document.Statements[0].Status, bundle.SHA256, bundle.Audit.KEVConflicts)
}
```

## Canonical VCIY & Companion Voxell Hubs

- **VCIY Vulnerability Index & MCP Server:** [https://vciy.com](https://vciy.com) | [https://vciy.com/mcp](https://vciy.com/mcp) | [https://app.vciy.com/](https://app.vciy.com/)
- **CISA KEV, OpenVEX Audit Gate & VDRs:** [https://vciy.com/kev](https://vciy.com/kev) | [https://vciy.com/vex](https://vciy.com/vex) | [https://vciy.com/vdr](https://vciy.com/vdr) | [https://vciy.com/verify](https://vciy.com/verify)
- **Empirical Scoreboards & Leaderboards:** [13-Model CVE & OpenVEX Safety Leaderboard](https://vciy.com/leaderboard) | [Multi-Authority Conflict Scoreboard](https://vciy.com/scoreboard) | [Authority Disagreements](https://vciy.com/disagreements) | [Trust & Provenance](https://vciy.com/trust)
- **Companion Go SDKs & Open Datasets:** [`VoxellInc/vciy-verify`](https://github.com/VoxellInc/vciy-verify) | [`VoxellInc/cve-conflict-benchmark`](https://github.com/VoxellInc/cve-conflict-benchmark) | [`VoxellInc/forge-go`](https://github.com/VoxellInc/forge-go) | [`VoxellInc/rag-contradiction-benchmark`](https://github.com/VoxellInc/rag-contradiction-benchmark)
- **Voxell Forge Verified Retrieval & MCP:** [https://voxell.ai](https://voxell.ai) | [https://voxell.ai/forge/](https://voxell.ai/forge/) | [https://voxell.ai/mcp/](https://voxell.ai/mcp/) | [https://voxell.ai/retrieval/](https://voxell.ai/retrieval/) | [https://voxell.ai/leaderboard/](https://voxell.ai/leaderboard/)

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
