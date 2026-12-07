package githubalerts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyfoxdesign/vuelta/internal/config"
	"github.com/luckyfoxdesign/vuelta/internal/vulnscan"
)

// testToken is a fictitious credential; it must never surface in errors.
const testToken = "vuelta-fake-test-token"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testClient(server *httptest.Server) Client {
	return Client{Transport: server.Client().Transport, RemoteURL: func(context.Context, string, string) (string, error) {
		return "git@github.com:acme/widget.git", nil
	}}
}

func testWorkspace(t *testing.T) config.Workspace {
	t.Helper()
	return config.Workspace{Path: t.TempDir(), Remote: "origin"}
}

func assertRedactedError(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), testToken) {
		t.Fatalf("error leaks token value: %v", err)
	}
}

func TestScanReadsDependabotAndGlobalAdvisory(t *testing.T) {
	var methods []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		switch r.URL.Path {
		case "/repos/acme/widget/dependabot/alerts":
			_, _ = fmt.Fprint(w, `[{"number":1,"dependency":{"package":{"name":"example","ecosystem":"go"},"manifest_path":"go.mod","scope":"runtime","relationship":"direct"},"security_advisory":{"ghsa_id":"GHSA-1234-5678-9abc","cve_id":"CVE-2026-1234","severity":"high"},"security_vulnerability":{"package":{"name":"example","ecosystem":"go"},"vulnerable_version_range":">= 1.0.0, < 1.2.3","first_patched_version":{"identifier":"1.2.3"}}}]`)
		case "/advisories/GHSA-1234-5678-9abc":
			// Global advisories report first_patched_version as a plain string.
			_, _ = fmt.Fprint(w, `{"ghsa_id":"GHSA-1234-5678-9abc","severity":"high","vulnerabilities":[{"package":{"name":"example","ecosystem":"go"},"vulnerable_version_range":">= 1.0.0, < 1.2.3","first_patched_version":"1.2.3"},{"package":{"name":"other","ecosystem":"go"},"vulnerable_version_range":null,"first_patched_version":null}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	findings, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL})
	if err != nil || len(findings) != 1 {
		t.Fatalf("Scan() = %+v, %v", findings, err)
	}
	if findings[0].ID != "GHSA-1234-5678-9abc" || findings[0].FixedVersion != "1.2.3" || findings[0].AffectedRange != ">= 1.0.0, < 1.2.3" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
	if findings[0].InstalledVersion != "" || findings[0].Dependency != "direct" || findings[0].Ecosystem != "go" || len(findings[0].Aliases) != 1 {
		t.Fatalf("misrepresented Dependabot metadata: %+v", findings[0])
	}
	encoded, err := json.Marshal(vulnscan.StructuredFindings(findings))
	if err != nil {
		t.Fatal(err)
	}
	const golden = `[{"id":"GHSA-1234-5678-9abc","kind":"package","package":"example","installed_version":"","fixed_versions":["1.2.3"],"severity":"high","target":"go.mod","source":"github-dependabot","aliases":["CVE-2026-1234"],"ecosystem":"go","dependency":"direct"}]`
	if string(encoded) != golden {
		t.Fatalf("Dependabot JSON contract changed: %s", encoded)
	}
	for _, method := range methods {
		if method != http.MethodGet {
			t.Fatalf("GitHub client made non-read-only request: %s", method)
		}
	}
}

func TestScanRefusesCrossOriginPagination(t *testing.T) {
	var otherRequests atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherRequests.Add(1)
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer other.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", fmt.Sprintf(`<%s/repos/acme/widget/dependabot/alerts?page=2>; rel="next"`, other.URL))
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	t.Setenv("GITHUB_TOKEN", testToken)
	_, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL, TokenEnv: "GITHUB_TOKEN"})
	if err == nil || !strings.Contains(err.Error(), "approved origin") {
		t.Fatalf("expected cross-origin pagination rejection, got %v", err)
	}
	if otherRequests.Load() != 0 {
		t.Fatal("cross-origin pagination server received a request")
	}
	assertRedactedError(t, err)
}

func TestScanRefusesRedirectsWithCredentials(t *testing.T) {
	var otherRequests atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherRequests.Add(1)
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer other.Close()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer server.Close()

	t.Setenv("GITHUB_TOKEN", testToken)
	_, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL, TokenEnv: "GITHUB_TOKEN"})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected redirect to fail closed, got %v", err)
	}
	if otherRequests.Load() != 0 {
		t.Fatal("redirect target received a request")
	}
	assertRedactedError(t, err)
}

func TestScanRejectsUnsafeAPIURLs(t *testing.T) {
	client := Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("request sent despite invalid API URL")
			return nil, nil
		}),
		RemoteURL: func(context.Context, string, string) (string, error) {
			return "git@github.com:acme/widget.git", nil
		},
	}
	cases := []struct {
		name   string
		apiURL string
	}{
		{"http downgrade", "http://api.github.com"},
		{"userinfo", "https://user:" + testToken + "@api.github.com"},
		{"missing host", "https:///repos"},
		{"query", "https://api.github.com?x=1"},
		{"unparsable", "https://api.github.com/%zz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: tc.apiURL})
			if err == nil {
				t.Fatalf("Scan accepted unsafe API URL %s", tc.name)
			}
			if strings.Contains(err.Error(), testToken) {
				t.Fatalf("error leaks URL credentials: %v", err)
			}
		})
	}
}

func TestScanRejectsUnapprovedTokenEnv(t *testing.T) {
	t.Setenv("VUELTA_TEST_ARBITRARY_SECRET", testToken)
	client := Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("request sent despite unapproved token_env")
			return nil, nil
		}),
		RemoteURL: func(context.Context, string, string) (string, error) {
			return "git@github.com:acme/widget.git", nil
		},
	}
	_, err := client.Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{TokenEnv: "VUELTA_TEST_ARBITRARY_SECRET"})
	if err == nil || !strings.Contains(err.Error(), "token_env") {
		t.Fatalf("expected token_env allowlist rejection, got %v", err)
	}
	assertRedactedError(t, err)
}

func TestScanBoundsPaginationPages(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?page=%d>; rel="next"`, r.Host, r.URL.Path, requests.Load()+1))
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	_, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exceeded %d pages", maxPages)) {
		t.Fatalf("expected bounded pagination error, got %v", err)
	}
	if requests.Load() != maxPages {
		t.Fatalf("pagination made %d requests, want %d", requests.Load(), maxPages)
	}
}

func TestScanBoundsDecodedAlerts(t *testing.T) {
	entry := `{"number":1,"dependency":{"package":{"name":"p"},"manifest_path":"m","scope":"runtime"},"security_advisory":{"ghsa_id":"GHSA-1111-2222-3333","severity":"high"}}`
	page := "[" + strings.Repeat(entry+",", 599) + entry + "]"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?page=2>; rel="next"`, r.Host, r.URL.Path))
		_, _ = fmt.Fprint(w, page)
	}))
	defer server.Close()

	_, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exceeded %d", maxAlerts)) {
		t.Fatalf("expected bounded alert count error, got %v", err)
	}
}

func TestScanBoundsResponseBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "["+strings.Repeat(" ", maxResponseBytes)+"]")
	}))
	defer server.Close()

	_, err := testClient(server).Scan(context.Background(), testWorkspace(t), config.GithubAdvisoriesConfig{APIURL: server.URL})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exceeded %d bytes", maxResponseBytes)) {
		t.Fatalf("expected bounded response body error, got %v", err)
	}
}

func TestAffectedBy(t *testing.T) {
	for _, tc := range []struct {
		version, vulnerableRange string
		affected, invalid        bool
	}{
		{version: "1.0.0", vulnerableRange: ">= 1.0.0, < 1.0.1", affected: true},
		{version: "1.0.1", vulnerableRange: ">= 1.0.0, < 1.0.1"},
		{version: "0.9.9", vulnerableRange: ">= 1.0.0, < 1.0.1"},
		{version: "1.2", vulnerableRange: "<= 1.2.0", affected: true},
		{version: "1.2.3", vulnerableRange: "= 1.2.3", affected: true},
		{version: "2.0.0", vulnerableRange: "> 1.9", affected: true},
		{version: "1.0.0", vulnerableRange: "", invalid: true},
		{version: "1.0.0", vulnerableRange: "^1.0.0", invalid: true},
		{version: "1.0.0", vulnerableRange: "< 0.1.0, >= 1.0.0-beta", invalid: true},
		{version: "1.0.0-rc.1", vulnerableRange: "< 1.0.1", invalid: true},
	} {
		affected, err := AffectedBy(tc.version, tc.vulnerableRange)
		if (err != nil) != tc.invalid || affected != tc.affected {
			t.Errorf("AffectedBy(%q, %q) = %v, %v", tc.version, tc.vulnerableRange, affected, err)
		}
	}
}

func TestAffectingAttributesAdvisoriesToQueriedVersions(t *testing.T) {
	var query string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/advisories" || r.Header.Get("Authorization") != "Bearer "+testToken {
			http.NotFound(w, r)
			return
		}
		query = r.URL.RawQuery
		_, _ = fmt.Fprint(w, `[
			{"ghsa_id":"GHSA-aaaa","severity":"high","vulnerabilities":[
				{"package":{"name":"Demo_Pkg","ecosystem":"pip"},"vulnerable_version_range":"< 2.0.1","first_patched_version":"2.0.1"},
				{"package":{"name":"unrelated","ecosystem":"pip"},"vulnerable_version_range":"not a range","first_patched_version":null}]},
			{"ghsa_id":"GHSA-bbbb","severity":"low","vulnerabilities":[
				{"package":{"name":"demo-pkg","ecosystem":"pip"},"vulnerable_version_range":">= 3.0.0","first_patched_version":null}]}]`)
	}))
	defer server.Close()

	t.Setenv("GITHUB_TOKEN", testToken)
	findings, err := testClient(server).Affecting(context.Background(), config.GithubAdvisoriesConfig{APIURL: server.URL, TokenEnv: "GITHUB_TOKEN"}, "pip", map[string][]string{"demo-pkg": {"2.0.0"}})
	if err != nil || len(findings) != 1 {
		t.Fatalf("Affecting() = %+v, %v", findings, err)
	}
	f := findings[0]
	if f.ID != "GHSA-aaaa" || f.Package != "Demo_Pkg" || f.InstalledVersion != "2.0.0" || f.FixedVersion != "2.0.1" || f.Severity != "HIGH" || f.Source != "github-dependabot" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(query, "affects=demo-pkg%402.0.0") || !strings.Contains(query, "ecosystem=pip") {
		t.Fatalf("unexpected advisory query: %s", query)
	}
}

func TestAffectingFailsClosed(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[{"ghsa_id":"GHSA-aaaa","severity":"high","vulnerabilities":[{"package":{"name":"demo","ecosystem":"npm"},"vulnerable_version_range":"^1.0.0","first_patched_version":"1.0.1"}]}]`)
	}))
	defer server.Close()
	cfg := config.GithubAdvisoriesConfig{APIURL: server.URL}
	many := map[string][]string{}
	for i := 0; i <= maxAffects; i++ {
		many[fmt.Sprintf("pkg%d", i)] = []string{"1.0.0"}
	}
	for name, tc := range map[string]struct {
		ecosystem string
		packages  map[string][]string
	}{
		"unsupported range":     {ecosystem: "npm", packages: map[string][]string{"demo": {"1.0.0"}}},
		"non-numeric version":   {ecosystem: "npm", packages: map[string][]string{"demo": {"1.0.0-beta"}}},
		"name splits the query": {ecosystem: "npm", packages: map[string][]string{"demo,evil": {"1.0.0"}}},
		"invalid ecosystem":     {ecosystem: "npm&type=malware", packages: map[string][]string{"demo": {"1.0.0"}}},
		"too many versions":     {ecosystem: "npm", packages: many},
	} {
		if findings, err := testClient(server).Affecting(context.Background(), cfg, tc.ecosystem, tc.packages); err == nil {
			t.Errorf("%s: expected failure, got %+v", name, findings)
		}
	}
}
