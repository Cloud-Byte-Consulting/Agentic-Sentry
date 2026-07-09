package auth

import (
	"net/http/httptest"
	"testing"
)

func TestStaticTokenCanCarryConfiguredDemoSubject(t *testing.T) {
	t.Setenv("GATEWAY_STATIC_SUBJECT_ID", "associate-demo")
	t.Setenv("GATEWAY_STATIC_SUBJECT_EMAIL", "associate@example.invalid")

	authenticator, err := New(nil, "demo-token")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer demo-token")

	subject, ok := authenticator.Authenticate(req)
	if !ok || subject == nil {
		t.Fatalf("static authentication did not return a subject: ok=%v subject=%+v", ok, subject)
	}
	if subject.SubjectID != "associate-demo" || subject.SubjectEmail != "associate@example.invalid" {
		t.Fatalf("unexpected static subject: %+v", subject)
	}
	if subject.Provider != "static" {
		t.Fatalf("provider = %q, want static", subject.Provider)
	}
}

func TestStaticTokenWithoutConfiguredSubjectKeepsLegacyNilSubject(t *testing.T) {
	t.Setenv("GATEWAY_STATIC_SUBJECT_ID", "")
	t.Setenv("GATEWAY_STATIC_SUBJECT_EMAIL", "")

	authenticator, err := New(nil, "demo-token")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer demo-token")

	subject, ok := authenticator.Authenticate(req)
	if !ok || subject != nil {
		t.Fatalf("legacy static authentication changed: ok=%v subject=%+v", ok, subject)
	}
}
