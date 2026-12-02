package input

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeJWT builds an unsigned, obviously synthetic token at test time so no
// token-shaped string is committed to the repository.
func fakeJWT() string {
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	p := enc.EncodeToString([]byte(`{"sub":"repo:example-org/example-repo:ref:refs/heads/main"}`))
	s := enc.EncodeToString([]byte("not-a-signature"))
	return h + "." + p + "." + s
}

func TestRejectJWTEverywhere(t *testing.T) {
	tok := fakeJWT()
	inputs := map[string]string{
		"bare":       tok,
		"bearer":     "Authorization: Bearer " + tok,
		"json value": `{"sub":"x","token":"` + tok + `"}`,
		"yaml value": "sub: x\ntoken: " + tok + "\n",
		"empty sig":  strings.TrimSuffix(tok, tok[strings.LastIndex(tok, ".")+1:]),
		"repo facts": "owner: example-org\nrepo: r\nsub_claim_prefix: " + tok + "\n",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			_, err := ParseClaims([]byte(in))
			if !errors.Is(err, ErrJWTRejected) {
				t.Fatalf("ParseClaims err = %v, want ErrJWTRejected", err)
			}
			_, err = ParseRepoFacts([]byte(in))
			if !errors.Is(err, ErrJWTRejected) {
				t.Fatalf("ParseRepoFacts err = %v, want ErrJWTRejected", err)
			}
			if strings.Contains(err.Error(), tok[:20]) {
				t.Fatal("error message echoes the token")
			}
		})
	}
}

func TestLoadClaimsFileWithJWTIsRejectedAndNotEchoed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(p, []byte(fakeJWT()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadClaims(p)
	if !errors.Is(err, ErrJWTRejected) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "eyJ") {
		t.Fatal("error echoes token bytes")
	}
}

func TestLoadDecodedClaims(t *testing.T) {
	c, err := LoadClaims(filepath.Join("..", "..", "testdata", "claims", "decoded.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sub, _ := c.String("sub"); sub != "repo:example-org@1001/new-service@3003:ref:refs/heads/main" {
		t.Fatalf("sub = %q", sub)
	}
	y, err := ParseClaims([]byte("sub: repo:example-org/r:pull_request\naud: sts.amazonaws.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if aud, _ := y.String("aud"); aud != "sts.amazonaws.com" {
		t.Fatalf("aud = %q", aud)
	}
}

func TestClaimsValidation(t *testing.T) {
	for name, in := range map[string]string{
		"empty":       "",
		"no sub":      `{"aud":"sts.amazonaws.com"}`,
		"sub not str": `{"sub": 5}`,
		"bad json":    `{"sub":`,
		"yaml list":   "- a\n- b\n",
	} {
		if _, err := ParseClaims([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestRepoFactsValidation(t *testing.T) {
	for name, in := range map[string]string{
		"missing repo":  "owner: example-org\n",
		"unknown field": "owner: example-org\nrepo: r\nimmutable: true\n",
		"bad date":      "owner: example-org\nrepo: r\ncreated_at: last tuesday\n",
		"slash in repo": "owner: example-org\nrepo: a/b\n",
		"negative id":   `{"owner":"example-org","repo":"r","repo_id":-1}`,
		"ref as branch": "owner: example-org\nrepo: r\ndefault_branch: refs/heads/main\n",
		"dotted owner":  "owner: example.org\nrepo: r\n",
		"dot repo":      "owner: example-org\nrepo: ..\n",
	} {
		if _, err := ParseRepoFacts([]byte(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestFileTooLarge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.yaml")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", maxInputBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRepoFacts(p); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

// PowerShell's ConvertTo-Json writes null for missing API fields.
func TestRepoFactsAcceptsNulls(t *testing.T) {
	in := `{"owner":"example-org","repo":"r","owner_id":1001,"repo_id":2002,"created_at":"2026-08-03T17:04:00Z",` +
		`"use_default":true,"include_claim_keys":null,"use_immutable_subject":null,"sub_claim_prefix":null}`
	f, err := ParseRepoFacts([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if f.UseImmutableSubject != nil || f.SubClaimPrefix != "" || f.IncludeClaimKeys != nil {
		t.Fatalf("nulls not treated as absent: %+v", f)
	}
}

// Auditor B1: wider token shapes.
func TestRejectJWTShapes(t *testing.T) {
	std := base64.StdEncoding
	url := base64.RawURLEncoding
	hdr := url.EncodeToString([]byte(`{"alg":"RS256"}`))
	cases := map[string]string{
		"padded standard base64": std.EncodeToString([]byte(`{"alg":"none"}`)) + "." + std.EncodeToString([]byte(`{"sub":"a/b+c"}`)) + "." + std.EncodeToString([]byte("sig?")),
		"jwe empty key":          url.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`)) + "..aXZpdml2aXY.Y2lwaGVydGV4dA.dGFndGFn",
		"header with whitespace": url.EncodeToString([]byte("{\n  \"alg\": \"none\"\n}")) + "." + url.EncodeToString([]byte(`{"sub":"x"}`)) + ".",
		"unsigned empty sig":     hdr + "." + url.EncodeToString([]byte(`{"sub":"x"}`)) + ".",
		"jwe with key":           hdr + ".a2V5a2V5a2V5.aXZpdml2aXY.Y2lwaGVydGV4dA.dGFndGFn",
		"payload with newline":   hdr + "." + url.EncodeToString([]byte("{\n\"sub\":\"x\"}")) + ".c2ln",
		"padded url header":      base64.URLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + url.EncodeToString([]byte(`{"sub":"x"}`)) + ".c2ln",
		"after a letter":         "new" + fakeJWT(),
		"in a path":              "example-org/new-service/" + fakeJWT() + "/x.yml",
	}
	for name, tok := range cases {
		if err := RejectJWTString("x " + tok + " y"); !errors.Is(err, ErrJWTRejected) {
			t.Errorf("%s: not rejected", name)
		}
	}
	for _, ok := range []string{"repo:example-org/r:ref:refs/heads/main", "eyJ", "example.com.", "v1.2.3",
		// Review round 1, low 5: repository names that start with "ew"/"ey"
		// after a letter, in uses and job_workflow_ref.
		"example-org/new-service/.github/workflows/deploy.yml@refs/heads/main",
		"example-org/new-service/.github/workflows/a.b.c.yml@v1",
		"example-org@1001/new-service@3003/.github/workflows/deploy.yml@refs/heads/main",
		"example-org/eyeball-service/.github/workflows/deploy.yml@main",
		"example-org/review-tools/.github/workflows/ci.yml",
		"example-org/preview-site.github.io",
	} {
		if err := RejectJWTString(ok); err != nil {
			t.Errorf("%q rejected", ok)
		}
	}
}

func TestJobWorkflowRefWithEwIsAccepted(t *testing.T) {
	in := `{"sub":"repo:example-org/new-service:ref:refs/heads/main",` +
		`"job_workflow_ref":"example-org/new-service/.github/workflows/deploy.yml@refs/heads/main"}`
	if _, err := ParseClaims([]byte(in)); err != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestRejectAfterDecoding(t *testing.T) {
	tok := fakeJWT()
	escaped := `\u0065` + tok[1:]
	bin := base64.StdEncoding.EncodeToString([]byte(tok))
	for name, in := range map[string]string{
		"claims json escape": `{"sub":"x","note":"` + escaped + `"}`,
		"claims yaml binary": "sub: x\nnote: !!binary " + bin + "\n",
		"claims yaml \\x":    "sub: x\nnote: \"\\x65" + tok[1:] + "\"\n",
		"claims key escape":  `{"sub":"x","` + escaped + `":1}`,
	} {
		_, err := ParseClaims([]byte(in))
		if !errors.Is(err, ErrJWTRejected) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	_, err := ParseRepoFacts([]byte(`{"owner":"example-org","repo":"r","owner_id":"` + escaped + `"}`))
	if err == nil || strings.Contains(err.Error(), tok[10:30]) {
		t.Fatalf("type error leaked or accepted: %v", err)
	}
}

// IN-001 documents what the guard does not detect. This test pins that list,
// so a change to the pattern has to update docs/rules.md and the README too.
// The tokens are built here from synthetic bytes; none is committed.
func TestJWTGuardKnownGaps(t *testing.T) {
	enc := base64.RawURLEncoding
	hdr := enc.EncodeToString([]byte(`{"alg":"none"}`))
	sig := enc.EncodeToString([]byte("not-a-signature"))
	jws := func(payload []byte) string { return hdr + "." + enc.EncodeToString(payload) + "." + sig }
	missed := map[string]string{
		// Compact JWS whose payload does not start with ey/ew. The PR 1
		// pattern matched these; it also matched any payload of four or more
		// characters.
		"payload is text":             jws([]byte("synthetic payload")),
		"payload is a JSON array":     jws([]byte(`[1,2,3]`)),
		"payload is binary":           jws([]byte{0, 1, 2, 3, 250, 251}),
		"payload starts with a space": jws([]byte(` {"sub":"x"}`)),
		"payload starts with a BOM":   jws([]byte("\xef\xbb\xbf{\"sub\":\"x\"}")),
		"payload is a nested JWT":     jws([]byte(fakeJWT())),
		// Never detected, before or after: the claims set is `{}` ("e30").
		"payload is an empty object": jws([]byte(`{}`)),
		// Never detected: forms other than the compact serialization.
		"JWS JSON serialization": `{"protected":"` + hdr + `","payload":"` + enc.EncodeToString([]byte(`{"sub":"x"}`)) + `","signature":"` + sig + `"}`,
		"dots percent-encoded":   strings.ReplaceAll(fakeJWT(), ".", "%2E"),
		"dots replaced by space": strings.ReplaceAll(fakeJWT(), ".", " "),
		"whole token in base64":  base64.StdEncoding.EncodeToString([]byte(fakeJWT())),
		"split across two lines": strings.Replace(fakeJWT(), ".", "\n.", 1),
	}
	for name, in := range missed {
		if err := RejectJWTString(in); err != nil {
			t.Errorf("%s: now rejected; update IN-001 in docs/rules.md and the README", name)
		}
	}
	// Compact tokens in either alphabet stay rejected.
	for _, in := range []string{fakeJWT(), base64.StdEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.StdEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + "." + sig} {
		if RejectJWTString(in) == nil {
			t.Error("compact token not rejected")
		}
	}
}
