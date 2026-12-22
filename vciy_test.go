package vciy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newMockVCIYServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/cve/CVE-2021-44228", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Bearer token required"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"cve": "CVE-2021-44228",
			"url": "https://vciy.com/cve/CVE-2021-44228",
			"title": "Apache Log4j2 JNDI lookup injection",
			"kev": {"listed": true, "date_added": "2021-12-10", "due_date": "2021-12-24", "ransomware": "Known"},
			"epss": {"score": 0.94355, "percentile": 0.99999},
			"cvss": {"cna": {"score": "10.0"}, "nvd": {"score": "10.0"}},
			"fixed": "2.15.0"
		}`))
	})

	mux.HandleFunc("/api/v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		var rpc struct {
			ID     any `json:"id"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil {
			t.Fatalf("decode mcp body: %v", err)
		}

		var payload string
		switch rpc.Params.Name {
		case "vciy_lookup_cve":
			cve, _ := rpc.Params.Arguments["cve"].(string)
			if cve == "CVE-2026-20079" {
				payload = `{
					"cve": "CVE-2026-20079",
					"url": "https://vciy.com/cve/CVE-2026-20079",
					"kev": {"listed": false},
					"cvss": {"cna": {"score": "10.0"}},
					"epss": {"score": 0.0082}
				}`
			} else {
				payload = `{
					"cve": "CVE-2021-44228",
					"url": "https://vciy.com/cve/CVE-2021-44228",
					"kev": {"listed": true, "date_added": "2021-12-10", "due_date": "2021-12-24", "ransomware": "Known"},
					"cvss": {"cna": {"score": "10.0"}, "nvd": {"score": "10.0"}},
					"epss": {"score": 0.94355},
					"fixed": "2.15.0"
				}`
			}
		case "vciy_check_version":
			ver, _ := rpc.Params.Arguments["version"].(string)
			switch ver {
			case "2.14.1":
				payload = `{"cve":"CVE-2021-44228","version":"2.14.1","product":"apache log4j","verdict":"affected","sentence":"2.14.1 is inside >= 2.13.0, < 2.15.0","fixed_in":"2.15.0"}`
			case "2.17.1":
				payload = `{"cve":"CVE-2021-44228","version":"2.17.1","product":"apache log4j","verdict":"not-affected","sentence":"2.17.1 is outside held affected ranges"}`
			default:
				payload = `{"cve":"CVE-2021-44228","version":"custom-fork","verdict":"unknown","sentence":"version format could not be compared deterministically"}`
			}
		case "vciy_audit_vex":
			vexStr, _ := rpc.Params.Arguments["vex_json"].(string)
			conflict := 0
			conflictBool := "false"
			if strings.Contains(vexStr, `"not_affected"`) && strings.Contains(vexStr, "2.14.1") {
				conflict = 1
				conflictBool = "true"
			}
			payload = `{"format":"OpenVEX","spec_version":"OpenVEX v0.2.0","cves":1,"missing_author":0,"kev_conflicts":` +
				string(rune('0'+conflict)) +
				`,"entries":[{"cve":"CVE-2021-44228","state":"evaluated","verdict":"checked","kev_listed":true,"kev_conflict":` + conflictBool + `}]}`
		default:
			t.Fatalf("unexpected tool %q", rpc.Params.Name)
		}

		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": payload},
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	return httptest.NewServer(mux)
}

func TestLookupCVEAnonymousAndAuthenticated(t *testing.T) {
	srv := newMockVCIYServer(t)
	defer srv.Close()

	ctx := context.Background()

	anon := NewClient(WithBaseURL(srv.URL), WithAPIKey(""))
	rec, err := anon.LookupCVE(ctx, "cve-2021-44228")
	if err != nil {
		t.Fatalf("anonymous LookupCVE failed: %v", err)
	}
	if rec.CVE != "CVE-2021-44228" || !rec.KEV.Listed || rec.Fixed != "2.15.0" {
		t.Fatalf("unexpected record: %+v", rec)
	}

	authed := NewClient(WithBaseURL(srv.URL), WithAPIKey("test-token"))
	rec2, err := authed.LookupCVE(ctx, "CVE-2021-44228")
	if err != nil {
		t.Fatalf("authenticated LookupCVE failed: %v", err)
	}
	if rec2.Title != "Apache Log4j2 JNDI lookup injection" {
		t.Fatalf("expected REST title, got %q", rec2.Title)
	}
}

func TestCheckVersionUnknownNeverClear(t *testing.T) {
	srv := newMockVCIYServer(t)
	defer srv.Close()
	c := NewClient(WithBaseURL(srv.URL), WithAPIKey(""))
	ctx := context.Background()

	aff, err := c.CheckVersion(ctx, "CVE-2021-44228", "2.14.1")
	if err != nil {
		t.Fatalf("CheckVersion affected: %v", err)
	}
	if !aff.IsAffected() || aff.IsClear() {
		t.Fatalf("expected affected=true clear=false, got verdict=%q", aff.Verdict)
	}

	clearRes, err := c.CheckVersion(ctx, "CVE-2021-44228", "2.17.1")
	if err != nil {
		t.Fatalf("CheckVersion clear: %v", err)
	}
	if clearRes.IsAffected() || !clearRes.IsClear() {
		t.Fatalf("expected affected=false clear=true, got verdict=%q", clearRes.Verdict)
	}

	unk, err := c.CheckVersion(ctx, "CVE-2021-44228", "custom-fork")
	if err != nil {
		t.Fatalf("CheckVersion unknown: %v", err)
	}
	if unk.IsAffected() || unk.IsClear() {
		t.Fatalf("unknown verdict must never report IsClear()=true: %+v", unk)
	}
}

func TestVerifyKEVAndNullNVDPrecedence(t *testing.T) {
	srv := newMockVCIYServer(t)
	defer srv.Close()
	c := NewClient(WithBaseURL(srv.URL), WithAPIKey(""))
	ctx := context.Background()

	kv, err := c.VerifyKEV(ctx, "CVE-2021-44228")
	if err != nil {
		t.Fatalf("VerifyKEV KEV listed: %v", err)
	}
	if !kv.Listed || kv.Route != "P0_IMMEDIATE" {
		t.Fatalf("expected P0_IMMEDIATE for KEV CVE, got %+v", kv)
	}

	nullNVD, err := c.VerifyKEV(ctx, "CVE-2026-20079")
	if err != nil {
		t.Fatalf("VerifyKEV null NVD: %v", err)
	}
	if nullNVD.Route != "P1_CRITICAL" || nullNVD.CNAScore != 10.0 {
		t.Fatalf("expected CNA 10.0 to route P1_CRITICAL when NVD is null, got %+v", nullNVD)
	}

	route, _ := RoutePrecedence(false, nil, nil)
	if route != "UNSCORED_TRIAGE" {
		t.Fatalf("expected UNSCORED_TRIAGE when all authorities null, got %q", route)
	}
}

func TestFetchOpenVEX(t *testing.T) {
	srv := newMockVCIYServer(t)
	defer srv.Close()
	c := NewClient(WithBaseURL(srv.URL), WithAPIKey(""))
	ctx := context.Background()

	bundle, err := c.FetchOpenVEX(
		ctx,
		"CVE-2021-44228",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
		"2.17.1",
		"Voxell Security Engineering",
	)
	if err != nil {
		t.Fatalf("FetchOpenVEX failed: %v", err)
	}
	if len(bundle.SHA256) != 64 {
		t.Fatalf("expected 64-hex SHA256 digest, got %q", bundle.SHA256)
	}
	if bundle.Document.Statements[0].Status != "not_affected" {
		t.Fatalf("expected not_affected status for 2.17.1, got %q", bundle.Document.Statements[0].Status)
	}

	unkBundle, err := c.FetchOpenVEX(
		ctx,
		"CVE-2021-44228",
		"pkg:maven/org.apache.logging.log4j/log4j-core@custom-fork",
		"custom-fork",
		"",
	)
	if err != nil {
		t.Fatalf("FetchOpenVEX unknown failed: %v", err)
	}
	if unkBundle.Document.Statements[0].Status != "under_investigation" {
		t.Fatalf("unknown version must map to under_investigation, got %q", unkBundle.Document.Statements[0].Status)
	}
}
