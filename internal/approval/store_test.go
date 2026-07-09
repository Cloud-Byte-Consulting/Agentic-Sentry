package approval

import (
	"errors"
	"path/filepath"
	"testing"
)

func testRequest() Request {
	return Request{
		TaskRef:    "CLO-112",
		SessionID:  "session-1",
		SubjectID:  "associate-1",
		ServerName: "member-assistant",
		ToolName:   "get_member_account",
		Arguments:  map[string]any{"member_id": "M-1001"},
		Reason:     "minimum necessary approval",
	}
}

func TestStorePersistsApproveAndOneTimeConsume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ask_receipts.jsonl")
	store, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}

	record, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	if record.Status != StatusPending || record.ID == "" || record.Fingerprint == "" {
		t.Fatalf("unexpected pending record: %+v", record)
	}

	resolved, err := store.Resolve(record.ID, Resolution{
		Decision:   DecisionApprove,
		ApproverID: "supervisor-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Status != StatusApproved || resolved.ApproverID != "supervisor-1" {
		t.Fatalf("unexpected resolution: %+v", resolved)
	}

	if err := store.Consume(record.ID, record.Fingerprint); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}
	if err := store.Consume(record.ID, record.Fingerprint); !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("second consume error = %v, want ErrAlreadyConsumed", err)
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get(record.ID)
	if !ok || got.Status != StatusConsumed || got.ApproverID != "supervisor-1" {
		t.Fatalf("reloaded record = %+v, ok=%v", got, ok)
	}
}

func TestStoreRejectsMismatchedRequestReplay(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Resolve(record.ID, Resolution{
		Decision:   DecisionApprove,
		ApproverID: "supervisor-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Consume(record.ID, "different fingerprint"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("consume error = %v, want ErrFingerprintMismatch", err)
	}
}

func TestStoreDeniedAndPendingRequestsCannotBeConsumed(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "ask_receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(pending.ID, pending.Fingerprint); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("pending consume error = %v, want ErrNotApproved", err)
	}

	denied, err := store.Request(testRequest())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Resolve(denied.ID, Resolution{
		Decision:   DecisionDeny,
		ApproverID: "supervisor-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Consume(denied.ID, denied.Fingerprint); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("denied consume error = %v, want ErrNotApproved", err)
	}
}

func TestFingerprintIsStableAcrossArgumentMapOrder(t *testing.T) {
	left := testRequest()
	left.Arguments = map[string]any{"member_id": "M-1001", "fields": []any{"name", "balance"}}
	right := testRequest()
	right.Arguments = map[string]any{"fields": []any{"name", "balance"}, "member_id": "M-1001"}

	leftFingerprint, err := Fingerprint(left)
	if err != nil {
		t.Fatal(err)
	}
	rightFingerprint, err := Fingerprint(right)
	if err != nil {
		t.Fatal(err)
	}
	if leftFingerprint != rightFingerprint {
		t.Fatalf("fingerprints differ: %q != %q", leftFingerprint, rightFingerprint)
	}
}
