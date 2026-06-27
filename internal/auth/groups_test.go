package auth

import (
	"os"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestGroupsFromClaimsAzure(t *testing.T) {
	claims := jwt.MapClaims{
		"groups": []interface{}{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "other-group"},
	}
	got := groupsFromClaims("azure", claims)
	want := []string{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "other-group"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("azure groups = %v, want %v", got, want)
	}
}

func TestGroupsFromClaimsAzureEmptyNoOverage(t *testing.T) {
	got := groupsFromClaims("azure", jwt.MapClaims{})
	if got != nil {
		t.Fatalf("azure without groups claim = %v, want nil (Phase A — group RBAC inactive)", got)
	}
}

func TestGroupsFromClaimsAzureOverageFailsClosed(t *testing.T) {
	claims := jwt.MapClaims{
		"_claim_names":   map[string]interface{}{"groups": "src1"},
		"_claim_sources": map[string]interface{}{"src1": map[string]interface{}{"endpoint": "https://graph.microsoft.com/..."}},
	}
	got := groupsFromClaims("azure", claims)
	if len(got) != 1 || got[0] != "_overage" {
		t.Fatalf("azure overage groups = %v, want [_overage]", got)
	}
}

func TestGroupsFromClaimsGoogleEmpty(t *testing.T) {
	got := groupsFromClaims("google", jwt.MapClaims{"sub": "123"})
	if got != nil {
		t.Fatalf("google without groups claim = %v, want nil", got)
	}
}

func TestGroupsFromClaimsGooglePresent(t *testing.T) {
	claims := jwt.MapClaims{"groups": []interface{}{"eng-readers"}}
	got := groupsFromClaims("google", claims)
	if len(got) != 1 || got[0] != "eng-readers" {
		t.Fatalf("google groups = %v", got)
	}
}

func TestGroupsFromClaimsAWS(t *testing.T) {
	claims := jwt.MapClaims{"cognito:groups": []interface{}{"admins", "users"}}
	got := groupsFromClaims("aws", claims)
	if len(got) != 2 || got[0] != "admins" {
		t.Fatalf("aws groups = %v", got)
	}
}

func TestGroupsFromClaimsOkta(t *testing.T) {
	claims := jwt.MapClaims{"groups": []string{"Everyone", "agentic_readers"}}
	got := groupsFromClaims("okta", claims)
	if len(got) != 2 || got[1] != "agentic_readers" {
		t.Fatalf("okta groups = %v", got)
	}
}

func TestGroupsFromClaimsGenericDefault(t *testing.T) {
	t.Setenv("OIDC_GROUPS_CLAIM", "")
	claims := jwt.MapClaims{"groups": []interface{}{"custom-a", "custom-b"}}
	got := groupsFromClaims("generic", claims)
	if len(got) != 2 || got[0] != "custom-a" {
		t.Fatalf("generic default groups = %v", got)
	}
}

func TestGroupsFromClaimsGenericEnvOverride(t *testing.T) {
	t.Setenv("OIDC_GROUPS_CLAIM", "member_of")
	claims := jwt.MapClaims{"member_of": []interface{}{"role-a"}}
	got := groupsFromClaims("generic", claims)
	if len(got) != 1 || got[0] != "role-a" {
		t.Fatalf("generic override groups = %v", got)
	}
}

func TestSubjectFromClaimsIncludesProviderAndGroups(t *testing.T) {
	claims := jwt.MapClaims{
		"sub":   "user-1",
		"email": "user@example.com",
		"groups": []interface{}{
			"11111111-1111-1111-1111-111111111111",
		},
	}
	sub := subjectFromClaims("azure", claims)
	if sub.Provider != "azure" || sub.SubjectID != "user-1" || sub.SubjectEmail != "user@example.com" {
		t.Fatalf("subject identity = %+v", sub)
	}
	if len(sub.Groups) != 1 || sub.Groups[0] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("subject groups = %v", sub.Groups)
	}
}

func TestGroupsFromClaimsUnknownProvider(t *testing.T) {
	got := groupsFromClaims("unknown", jwt.MapClaims{"groups": []interface{}{"x"}})
	if got != nil {
		t.Fatalf("unknown provider groups = %v, want nil", got)
	}
}

func init() {
	// Ensure generic override test does not leak env to other packages' parallel tests.
	os.Unsetenv("OIDC_GROUPS_CLAIM")
}
